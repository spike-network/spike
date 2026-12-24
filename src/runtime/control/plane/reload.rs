//! Configuration reload, provider staging, and snapshot activation.

use super::*;
use crate::runtime::provider::refresh::ProviderLoadOutcome;

pub(super) struct ReloadCacheTarget {
    pub(super) profile_path: PathBuf,
    pub(super) targeted_provider_refresh: bool,
}

pub(super) enum SnapshotActivationReason {
    Profile { scheduled_provider_refresh: bool },
    Network,
}

/// A resource downloaded outside the reload lock, waiting to be staged into
/// the next cache generation. `text` is absent when there is nothing to stage.
#[derive(Clone)]
pub(super) struct FetchedProvider {
    pub(super) provider: ExternalProvider,
    /// Downloaded cache bytes; text resources are already validated as UTF-8.
    pub(super) body: Option<Vec<u8>>,
    pub(super) database: Option<Vec<u8>>,
}

impl ControlPlane {
    test_support_fn! {
        #[cfg(any(target_os = "macos", windows))]
        pub(crate) async fn set_embedded_tun_gateway(
            &self,
            config: Option<GatewayRuntimeConfig>,
        ) -> Result<()> {
            let _reload_guard = self.reload_lock.lock().await;
            if config.is_none()
                && let Some(previous) = self.transparent.gateway_config()
            {
                previous.disable_managed_gateway();
            }
            self.set_embedded_tun_gateway_locked(config).await
        }
    }

    test_support_fn! {
        #[cfg(feature = "test-support")]
        pub(in crate::runtime::control) async fn refresh_providers(
            &self,
            force_refresh: bool,
            progress: Option<&crate::runtime::provider::refresh::ProviderRefreshProgress>,
        ) -> Result<crate::runtime::ControlReload> {
            self.reload_snapshot_with_progress(true, force_refresh, false, progress)
                .await
        }
    }

    test_support_fn! {
        pub(in crate::runtime::control) async fn reload_snapshot_locked(
            &self,
            scheduled_provider_refresh: bool,
            force_provider_refresh: bool,
            provider_cache_only: bool,
        ) -> Result<crate::runtime::ControlReload> {
            self.reload_snapshot_with_provider_locked(
                scheduled_provider_refresh,
                force_provider_refresh,
                provider_cache_only,
                None,
            )
            .await
        }
    }

    test_support_fn! {
        pub(in crate::runtime::control) async fn reload_managed_profile_locked(
            &self,
            profile_path: &Path,
            url: &str,
            text: &str,
        ) -> Result<crate::runtime::ControlReload> {
            let cache_generation = Arc::new(
                crate::runtime::provider::cache_generation::CacheGeneration::begin(
                    &self.directories.cache_dir,
                )
                .await?,
            );
            crate::runtime::provider::remote_cache::write_staged_cache_entry(
                &cache_generation,
                cache_generation.directory(),
                "managed-profile",
                url,
                text.as_bytes(),
            )
            .await?;
            self.reload_snapshot_with_cache_generation_locked(
                false,
                false,
                false,
                ReloadCacheTarget {
                    profile_path: profile_path.to_path_buf(),
                    targeted_provider_refresh: false,
                },
                None,
                cache_generation,
            )
            .await
        }
    }

    // Callers retain the reload and device locks through preparation and activation.
    test_support_fn! {
        pub(in crate::runtime::control) async fn activate_prepared_snapshot_locked(
            &self,
            current: Arc<RuntimeSnapshot>,
            snap: Arc<RuntimeSnapshot>,
            candidate_stores: Arc<RuntimeStores>,
            same_profile: bool,
            scheduled_provider_refresh: bool,
        ) -> Result<crate::runtime::ControlReload> {
            let previous = Arc::clone(&current);
            let generation = snap.provider_load_generation();
            let result = self
                .activate_snapshot_locked(
                    current,
                    snap,
                    candidate_stores,
                    same_profile,
                    SnapshotActivationReason::Profile {
                        scheduled_provider_refresh,
                    },
                )
                .await;
            if result.is_err()
                && let Some(generation) = generation
            {
                self.record_provider_load_outcomes(
                    &previous,
                    generation.take_provider_loads(),
                    true,
                );
            }
            result
        }
    }

    test_support_fn! {
        pub(in crate::runtime::control) async fn validate_profile_candidate_locked(
            &self,
            profile_path: &Path,
            installed_modules_dir: Option<&Path>,
        ) -> Result<()> {
            self.validate_profile_module_candidate_locked(profile_path, installed_modules_dir, None)
                .await
        }
    }

    pub async fn set_outbound(
        &self,
        request: crate::runtime::ControlOutboundRequest,
    ) -> Result<crate::runtime::ControlOutbound> {
        let _outbound_guard = self.outbound_lock.lock().await;
        self.set_outbound_locked(request)
    }

    pub async fn set_global_policy(
        &self,
        policy: String,
    ) -> Result<crate::runtime::ControlOutbound> {
        let _outbound_guard = self.outbound_lock.lock().await;
        let (mode, _) = self.state.load().router.outbound_mode();
        self.set_outbound_locked(crate::runtime::ControlOutboundRequest {
            mode,
            policy: Some(policy),
        })
    }

    pub(in crate::runtime::control) fn set_outbound_locked(
        &self,
        request: crate::runtime::ControlOutboundRequest,
    ) -> Result<crate::runtime::ControlOutbound> {
        let snapshot = self.state.load();
        let response = crate::runtime::http_api::context::apply_outbound_request(
            &snapshot.router,
            &snapshot.engine,
            request,
        )?;
        self.events.publish("outbound.changed", &response);
        Ok(response)
    }

    pub async fn reload(&self) -> Result<crate::runtime::ControlReload> {
        self.reload_if_profile_matches(None).await
    }

    pub async fn reload_if_profile_matches(
        &self,
        expected: Option<&Path>,
    ) -> Result<crate::runtime::ControlReload> {
        let _reload_guard = self.reload_lock.lock().await;
        ensure!(
            expected.is_none_or(|path| self.active_profile_path() == path),
            "Active configuration changed; retry the operation"
        );
        match self.reload_snapshot_locked(false, false, false).await {
            Ok(reload) => {
                self.provider_refresh_notify.notify_one();
                self.events.publish("runtime.reloaded", &reload);
                Ok(reload)
            }
            Err(error) => {
                self.events.publish(
                    "runtime.reload-failed",
                    serde_json::json!({ "error": format!("{error:#}") }),
                );
                Err(error)
            }
        }
    }

    #[cfg(any(target_os = "macos", windows))]
    pub(super) async fn set_embedded_tun_gateway_locked(
        &self,
        config: Option<GatewayRuntimeConfig>,
    ) -> Result<()> {
        let previous = self.transparent.gateway_config();
        self.transparent.gateway_config.store(config.map(Arc::new));
        if let Err(error) = self.reload_snapshot_locked(false, false, true).await {
            self.transparent.gateway_config.store(previous);
            return Err(error.context("apply engine TUN gateway configuration"));
        }
        // A freshly attached plan must describe the active profile; otherwise
        // the host would restart Enhanced Mode with the same stale plan forever.
        if self.state.load().capture_restart_required() {
            self.transparent.gateway_config.store(previous);
            let restored = self.reload_snapshot_locked(false, false, true).await;
            let error = anyhow::anyhow!(
                "TUN capture plan does not match the active profile; prepare it again"
            );
            return Err(match restored {
                Ok(_) => error,
                Err(restore) => error.context(format!("restore previous capture: {restore:#}")),
            });
        }
        Ok(())
    }

    pub async fn preview_reload(&self) -> crate::runtime::ControlReloadPreview {
        let _reload_guard = self.reload_lock.lock().await;
        let _device_guard = self.device_lock.lock().await;
        let current = self.state.load_full();
        let Some(revision) = current.revision.checked_add(1) else {
            return invalid_reload_preview(current.revision, "revision_exhausted", None);
        };
        let runtime_metrics = self.conn_log.runtime_metrics();
        let profile_path = self.active_profile_path();
        let stores = self.current_stores();
        let gateway_config = self.transparent.gateway_config();
        let candidate = load_snapshot_at_revision(
            &profile_path,
            Vec::new(),
            revision,
            &stores,
            &self.directories,
            SnapshotLoadOptions {
                gateway_config: gateway_config.as_deref(),
                listener_security: Some(&self.transparent.reload_config.active_listener_security),
                candidate_listener_security: Some(
                    &self.transparent.reload_config.candidate_listener_security,
                ),
                mtproto_port: self.transparent.reload_config.effective.mtproto_port,
                disable_skip_proxy: self.transparent.reload_config.disable_skip_proxy,
                transparent_hijack_port: self.transparent.reload_config.transparent_hijack_port,
                allow_stale_on_error: true,
                force_provider_refresh: false,
                policy_path_cache_only: true,
                remote_cache_only: false,
                remote_cache_writes: false,
                editor_source_directories: None,
                retain_profile_documents: false,
                refresh_geoip: false,
                cache_generation: None,
                provider_refresh_progress: None,
                require_complete_policy_paths: false,
                activate_runtime_state: false,
                activate_selection_state: false,
                remote_policy: Some(&current),
                reuse_geoip: Some(&current.geoip),
                reuse_script_store: None,
                bundled_geodata: Some(&self.bundled_geodata),
                installed_modules_dir: None,
                module_source_overrides: None,
                network: None,
                runtime_metrics: &runtime_metrics,
            },
        )
        .await;
        let candidate = match candidate {
            Ok(candidate) => candidate,
            Err(error) => {
                return invalid_reload_preview(current.revision, "invalid_candidate", Some(&error));
            }
        };
        let changes = match reload_changes(&current, &candidate, &self.transparent.reload_config) {
            Ok(changes) => changes,
            Err(error) => {
                return invalid_reload_preview(current.revision, "invalid_candidate", Some(&error));
            }
        };
        crate::runtime::ControlReloadPreview {
            schema_version: crate::runtime::CONTROL_RELOAD_PREVIEW_SCHEMA_VERSION,
            ok: true,
            classification: changes.classification(),
            current_revision: current.revision,
            candidate_revision: Some(candidate.revision),
            hot_applied: changes.hot_applied,
            restart_required: changes.restart_required,
            errors: Vec::new(),
        }
    }

    pub(in crate::runtime::control) fn touch_provider_cache(&self, provider: &ExternalProvider) {
        if provider.source_kind != "remote" || provider.geodata_database().is_some() {
            return;
        }
        let (cache_dir, namespace) = match provider.type_name.as_str() {
            "policy-group" => (self.directories.cache_dir.join("policy-path"), ""),
            "include" => (self.directories.cache_dir.clone(), "include"),
            "script" => (self.directories.cache_dir.clone(), "scripts"),
            "map-local" => (self.directories.cache_dir.clone(), "map-local"),
            _ => (self.directories.cache_dir.clone(), "ruleset"),
        };
        let _ = crate::runtime::provider::remote_cache::touch_cache_mtime(
            &cache_dir,
            namespace,
            &provider.source,
        );
    }

    /// Download one resource without holding the reload lock or a cache
    /// generation. Databases are replaced in place; other remote resources are
    /// returned so the caller can stage them into the next generation.
    pub(super) async fn fetch_external_provider(
        &self,
        provider: &ExternalProvider,
    ) -> Result<FetchedProvider> {
        let mut fetched = FetchedProvider {
            provider: provider.clone(),
            body: None,
            database: None,
        };
        if let Some(database) = provider.geodata_database() {
            if provider.source_kind != "remote" {
                geoip::GeoDb::open(Path::new(&provider.source))?;
                return Ok(fetched);
            }
            let snap = self.current();
            let policy = crate::runtime::snapshot::active_remote_fetch_policy(
                Arc::clone(&snap.router),
                Arc::clone(&snap.engine),
                Arc::clone(&snap.geoip),
            );
            let name = match database {
                crate::runtime::ControlGeodataDatabase::Country => "GeoLite2-Country.mmdb",
                crate::runtime::ControlGeodataDatabase::Asn => "GeoLite2-ASN.mmdb",
            };
            fetched.database = Some(
                geoip::fetch_database_contents(&provider.source, name, &policy)
                    .await
                    .context("update selected geodata database")?,
            );
            return Ok(fetched);
        }
        if provider.source_kind != "remote" {
            // Local files are re-read during the subsequent reload.
            return Ok(fetched);
        }
        let snap = self.current();
        let base_dir = self
            .profile_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let mut fetch_policy = crate::runtime::snapshot::active_remote_fetch_policy(
            Arc::clone(&snap.router),
            Arc::clone(&snap.engine),
            Arc::clone(&snap.geoip),
        );
        fetch_policy.pinned_cache = true;
        let interval = Duration::from_secs(provider.update_interval_seconds.max(1));
        let (cache_dir, namespace, resource_kind) =
            Self::provider_cache_location(provider, &self.directories.cache_dir);
        let mut opts = crate::runtime::provider::remote_cache::RemoteCacheOptions {
            // Nothing is written here; the path only keys concurrent fetches.
            cache_dir,
            force_refresh: true,
            cache_only: false,
            allow_stale_on_error: false,
            cache_writes: false,
            ..Default::default()
        };
        let geosite = provider.type_name == "ruleset"
            && provider
                .ruleset_types
                .iter()
                .any(|rtype| rtype == "GEOSITE");
        if provider.type_name == "map-local" || geosite {
            // Mapped responses and domain databases may be binary; mapped
            // responses use their own size bound.
            if provider.type_name == "map-local" {
                opts.max_bytes = crate::runtime::http_inspect::map_local::MAX_MAP_LOCAL_BYTES;
            }
            let (body, _) = crate::runtime::provider::remote_cache::load_bytes_with_policy(
                &provider.source,
                &base_dir,
                namespace,
                resource_kind,
                interval,
                &opts,
                &fetch_policy,
            )
            .await
            .with_context(|| {
                format!(
                    "force-fetch {} provider {} from {}",
                    provider.type_name,
                    provider.id,
                    crate::runtime::provider::remote_cache::display_remote_resource(
                        &provider.source
                    )
                )
            })?;
            if geosite {
                crate::profile::GeoSiteDatabase::decode(body.as_slice()).map_err(|error| {
                    anyhow::anyhow!(
                        "provider {} returned an invalid GEOSITE database from {}: {error}",
                        provider.id,
                        crate::runtime::provider::remote_cache::display_remote_resource(
                            &provider.source
                        )
                    )
                })?;
            }
            fetched.body = Some(body);
            return Ok(fetched);
        }
        let (text, _) = crate::runtime::provider::remote_cache::load_text_with_policy(
            &provider.source,
            &base_dir,
            namespace,
            resource_kind,
            interval,
            &opts,
            &fetch_policy,
        )
        .await
        .with_context(|| {
            format!(
                "force-fetch {} provider {} from {}",
                provider.type_name,
                provider.id,
                crate::runtime::provider::remote_cache::display_remote_resource(&provider.source)
            )
        })?;
        if provider.type_name == "policy-group"
            && crate::runtime::provider::policy_path::policy_list_is_malformed(&text)
        {
            anyhow::bail!(
                "provider {} returned a malformed policy list from {}",
                provider.id,
                crate::runtime::provider::remote_cache::display_remote_resource(&provider.source)
            );
        }
        fetched.body = Some(text.into_bytes());
        Ok(fetched)
    }

    fn provider_cache_location(
        provider: &ExternalProvider,
        cache_root: &Path,
    ) -> (PathBuf, &'static str, &'static str) {
        match provider.type_name.as_str() {
            "policy-group" => (cache_root.join("policy-path"), "", "policy-path"),
            "include" => (cache_root.to_path_buf(), "include", "include"),
            "script" => (cache_root.to_path_buf(), "scripts", "script"),
            "map-local" => (cache_root.to_path_buf(), "map-local", "map-local"),
            _ => (cache_root.to_path_buf(), "ruleset", "ruleset"),
        }
    }

    pub(super) async fn stage_fetched_providers(
        fetched: &[FetchedProvider],
        cache_generation: &Arc<crate::runtime::provider::cache_generation::CacheGeneration>,
    ) -> Result<()> {
        for fetched in fetched {
            let Some(body) = fetched.body.as_deref() else {
                continue;
            };
            let (cache_dir, namespace, _) =
                Self::provider_cache_location(&fetched.provider, cache_generation.directory());
            crate::runtime::provider::remote_cache::write_staged_cache_entry(
                cache_generation,
                &cache_dir,
                namespace,
                &fetched.provider.source,
                body,
            )
            .await?;
        }
        Ok(())
    }

    pub(super) fn geodata_sources<'a>(
        snap: &'a RuntimeSnapshot,
        cache_root: &Path,
    ) -> Vec<(crate::runtime::ControlGeodataDatabase, &'a str, Duration)> {
        crate::runtime::provider::refresh::geodata_refresh_after(
            cache_root,
            (
                snap.general.geoip_maxmind_url.as_deref(),
                snap.geoip.loaded(),
            ),
            (
                snap.general.asn_maxmind_url.as_deref(),
                snap.geoip.asn_database_info().is_some(),
            ),
            !snap.general.disable_geoip_db_auto_update,
        )
    }

    #[cfg(feature = "test-support")]
    async fn reload_snapshot_with_progress(
        &self,
        scheduled_provider_refresh: bool,
        force_provider_refresh: bool,
        provider_cache_only: bool,
        progress: Option<&crate::runtime::provider::refresh::ProviderRefreshProgress>,
    ) -> Result<crate::runtime::ControlReload> {
        let _reload_guard = self.reload_lock.lock().await;
        self.reload_snapshot_with_provider_and_progress_locked(
            &self.active_profile_path(),
            scheduled_provider_refresh,
            force_provider_refresh,
            provider_cache_only,
            None,
            progress,
        )
        .await
    }

    async fn reload_snapshot_with_provider_locked(
        &self,
        scheduled_provider_refresh: bool,
        force_provider_refresh: bool,
        provider_cache_only: bool,
        provider: Option<&FetchedProvider>,
    ) -> Result<crate::runtime::ControlReload> {
        self.reload_snapshot_with_provider_and_progress_locked(
            &self.active_profile_path(),
            scheduled_provider_refresh,
            force_provider_refresh,
            provider_cache_only,
            provider,
            None,
        )
        .await
    }

    pub(super) async fn reload_snapshot_with_provider_and_progress_locked(
        &self,
        profile_path: &Path,
        scheduled_provider_refresh: bool,
        force_provider_refresh: bool,
        provider_cache_only: bool,
        provider: Option<&FetchedProvider>,
        progress: Option<&crate::runtime::provider::refresh::ProviderRefreshProgress>,
    ) -> Result<crate::runtime::ControlReload> {
        let cache_generation = Arc::new(
            crate::runtime::provider::cache_generation::CacheGeneration::begin(
                &self.directories.cache_dir,
            )
            .await?,
        );
        if let Some(provider) = provider {
            Self::stage_fetched_providers(std::slice::from_ref(provider), &cache_generation)
                .await?;
        }
        self.reload_snapshot_with_cache_generation_locked(
            scheduled_provider_refresh,
            force_provider_refresh,
            provider_cache_only,
            ReloadCacheTarget {
                profile_path: profile_path.to_path_buf(),
                targeted_provider_refresh: provider.is_some(),
            },
            progress,
            cache_generation,
        )
        .await
    }

    pub(super) async fn reload_snapshot_with_cache_generation_locked(
        &self,
        scheduled_provider_refresh: bool,
        force_provider_refresh: bool,
        provider_cache_only: bool,
        target: ReloadCacheTarget,
        progress: Option<&crate::runtime::provider::refresh::ProviderRefreshProgress>,
        cache_generation: Arc<crate::runtime::provider::cache_generation::CacheGeneration>,
    ) -> Result<crate::runtime::ControlReload> {
        let _device_guard = self.device_lock.lock().await;
        let current = self.state.load_full();
        let revision = current
            .revision
            .checked_add(1)
            .context("runtime revision exhausted")?;
        let runtime_metrics = self.conn_log.runtime_metrics();
        let ReloadCacheTarget {
            profile_path,
            targeted_provider_refresh,
        } = target;
        let current_stores = self.current_stores();
        let gateway_config = self.transparent.gateway_config();
        let same_profile = current_stores.is_profile(&profile_path).await;
        if !same_profile
            && let Err(error) =
                crate::runtime::provider::managed_profile::recover_interrupted_managed_update(
                    &profile_path,
                    &self.directories.cache_dir,
                )
                .await
        {
            warn!(error = %error, "managed profile recovery failed");
        }
        let candidate_stores = if same_profile {
            current_stores
        } else {
            Arc::new(
                RuntimeStores::open_for_reload(&profile_path, &self.directories.state_dir).await,
            )
        };
        let candidate = load_snapshot_at_revision(
            &profile_path,
            Vec::new(),
            revision,
            &candidate_stores,
            &self.directories,
            SnapshotLoadOptions {
                gateway_config: gateway_config.as_deref(),
                listener_security: Some(&self.transparent.reload_config.active_listener_security),
                candidate_listener_security: Some(
                    &self.transparent.reload_config.candidate_listener_security,
                ),
                mtproto_port: self.transparent.reload_config.effective.mtproto_port,
                disable_skip_proxy: self.transparent.reload_config.disable_skip_proxy,
                transparent_hijack_port: self.transparent.reload_config.transparent_hijack_port,
                allow_stale_on_error: provider_cache_only || !scheduled_provider_refresh,
                force_provider_refresh,
                policy_path_cache_only: provider_cache_only || !scheduled_provider_refresh,
                remote_cache_only: provider_cache_only,
                remote_cache_writes: true,
                editor_source_directories: None,
                retain_profile_documents: self.embedded_host,
                refresh_geoip: scheduled_provider_refresh && !targeted_provider_refresh,
                cache_generation: Some(&cache_generation),
                provider_refresh_progress: progress,
                require_complete_policy_paths: scheduled_provider_refresh
                    && !targeted_provider_refresh,
                activate_runtime_state: true,
                activate_selection_state: false,
                remote_policy: Some(&current),
                reuse_geoip: None,
                reuse_script_store: Some(&current.scripts),
                bundled_geodata: Some(&self.bundled_geodata),
                installed_modules_dir: None,
                module_source_overrides: None,
                network: None,
                runtime_metrics: &runtime_metrics,
            },
        )
        .await;
        let snap = match candidate {
            Ok(snapshot) => snapshot,
            Err(error) => {
                self.record_provider_load_outcomes(
                    &current,
                    cache_generation.take_provider_loads(),
                    true,
                );
                return Err(error);
            }
        };
        if let Err(error) = snap.prepare_remote_cache().await {
            self.record_provider_load_outcomes(&current, snap.take_provider_load_outcomes(), true);
            return Err(error).context("prepare remote resource caches");
        }
        self.activate_prepared_snapshot_locked(
            current,
            snap,
            candidate_stores,
            same_profile,
            scheduled_provider_refresh,
        )
        .await
    }

    // Callers retain the reload and device locks through preparation and activation.
    pub(super) async fn activate_snapshot_locked(
        &self,
        current: Arc<RuntimeSnapshot>,
        mut snap: Arc<RuntimeSnapshot>,
        candidate_stores: Arc<RuntimeStores>,
        same_profile: bool,
        reason: SnapshotActivationReason,
    ) -> Result<crate::runtime::ControlReload> {
        ensure!(
            Arc::ptr_eq(&current, &self.state.load_full())
                && self.active_profile_path() == current.profile_path,
            "Prepared activation runtime changed"
        );
        let profile_path = snap.profile_path.clone();
        let activation_plan = crate::runtime::control::reload::SnapshotActivationPlan::new(
            &current,
            &snap,
            &self.transparent.reload_config,
        )?;
        // Reject retained candidates before listener/network/cache side effects.
        let prepared = Arc::get_mut(&mut snap)
            .context("provider refresh candidate snapshot is unexpectedly shared")?;
        // Plan from the cache view this activation publishes, not the one it
        // replaces, so refreshed resources are not immediately due again.
        let cache_view = prepared
            .staged_cache_dir()
            .unwrap_or(&self.directories.cache_dir);
        if matches!(reason, SnapshotActivationReason::Profile { .. }) {
            prepared.provider_refresh = ProviderRefreshPlan::from_resources(
                &prepared.ruleset_resources,
                &prepared.engine.refresh_specs(),
                cache_view,
                &self.directories.cache_dir,
                (
                    prepared.general.geoip_maxmind_url.as_deref(),
                    prepared.geoip.loaded(),
                ),
                (
                    prepared.general.asn_maxmind_url.as_deref(),
                    prepared.geoip.asn_database_info().is_some(),
                ),
                !prepared.general.disable_geoip_db_auto_update,
            )
            .with_remote_includes(&prepared.remote_include_resources, cache_view)
            .with_scripts(&prepared.scripts.script_resources(), cache_view)
            .with_map_local(
                &prepared.http_inspect.map_local.remote_resources(),
                cache_view,
            );
        }
        let crate::runtime::control::reload::SnapshotActivationPlan {
            reload,
            current_plan,
            candidate_plan,
            current_mtproto_listen,
            candidate_mtproto_listen,
            candidate_startup,
            ..
        } = &activation_plan;
        let candidate_gateway = snap.gateway.as_ref();
        let mut routes_applied = false;
        if let Some(routes) = &self.transparent.routes {
            let gateway = candidate_gateway
                .as_ref()
                .context("TUN route reload lost its gateway policy")?;
            let profile = Arc::clone(&snap.profile);
            let gateway = gateway.effective_plan();
            run_blocking_manager(Arc::clone(routes), "TUN route manager", move |manager| {
                manager.reconcile(&profile, &gateway)
            })
            .await
            .context("apply reloaded TUN route plan")?;
            routes_applied = true;
        }
        let mut tproxy_applied = false;
        if let Some(tproxy) = &self.transparent.tproxy {
            let gateway = candidate_gateway
                .as_ref()
                .context("Linux TPROXY reload lost its gateway policy")?;
            let profile = Arc::clone(&snap.profile);
            let gateway = gateway.effective_plan();
            let result =
                run_blocking_manager(Arc::clone(tproxy), "Linux TPROXY manager", move |manager| {
                    manager.reconcile(&profile, &gateway)
                })
                .await
                .context("apply reloaded Linux TPROXY plan");
            if let Err(error) = result {
                let rollback = self
                    .rollback_reload_network(&current, false, routes_applied)
                    .await;
                return Err(reload_activation_failure(error, rollback));
            }
            tproxy_applied = true;
        }
        {
            let mut listeners = self.listeners.lock().await;
            let result = listeners
                .reconcile_with_http_auth(
                    candidate_plan.data_addrs(),
                    *candidate_mtproto_listen,
                    snap.port_forwarding.iter().cloned().collect(),
                    candidate_plan.http_listener_authentication(),
                )
                .await
                .context("migrate reusable listeners");
            if let Err(error) = result {
                let mut rollback = Vec::new();
                if let Err(rollback_error) = listeners
                    .reconcile_with_http_auth(
                        current_plan.data_addrs(),
                        *current_mtproto_listen,
                        current.port_forwarding.iter().cloned().collect(),
                        current_plan.http_listener_authentication(),
                    )
                    .await
                    .context("restore previous listeners")
                {
                    rollback.push(rollback_error);
                }
                drop(listeners);
                rollback.extend(
                    self.rollback_reload_network(&current, tproxy_applied, routes_applied)
                        .await,
                );
                return Err(reload_activation_failure(error, rollback));
            }
        }
        // Provider downloads are intentionally complete before taking this
        // short lock. Re-apply the latest persisted choices under the same
        // lock as the snapshot swap so a selection or avoidance update made
        // while the candidate was loading cannot be lost at activation.
        let (prev, selection_warnings) = {
            let _selection_guard = self.selection_lock.lock().await;
            let _outbound_guard = self.outbound_lock.lock().await;
            if same_profile {
                snap.engine
                    .inherit_compatible_group_state(&current.engine)
                    .await;
            }
            let fallback_policy = snap
                .engine
                .inherit_router_outbound_mode(&snap.router, &current.router);
            let selection_warnings =
                apply_group_selections(&snap.engine, &candidate_stores.selection, Vec::new()).await;
            snap.engine
                .attach_connection_log(Arc::clone(&self.conn_log));
            if let Some(handler) = current.engine.peer_inbound() {
                snap.engine.attach_peer_inbound(handler);
            }
            bind_script_runtime(
                &snap,
                &self.events,
                self.script_control_plane()
                    .map(|plane| plane as Weak<dyn crate::runtime::control_hooks::ControlHooks>),
            );
            snap.router
                .attach_metered_mode(Some(Arc::clone(&self.metered)));
            let dns = Arc::clone(&snap.dns);
            let fake_activation = match async {
                activation_plan
                    .verify(&current, &snap, &self.transparent.reload_config)
                    .context("verify snapshot activation plan")?;
                let activation = dns
                    .prepare_fake_ip_activation()
                    .await
                    .context("activate fake-IP state")?;
                activation_plan.verify(&current, &snap, &self.transparent.reload_config)?;
                snap.commit_remote_cache()
                    .context("publish remote resource caches")?;
                Ok::<_, anyhow::Error>(activation)
            }
            .await
            {
                Ok(activation) => activation,
                Err(error) => {
                    drop(_outbound_guard);
                    drop(_selection_guard);
                    let mut rollback = Vec::new();
                    if let Err(error) = self
                        .listeners
                        .lock()
                        .await
                        .reconcile_with_http_auth(
                            current_plan.data_addrs(),
                            *current_mtproto_listen,
                            current.port_forwarding.iter().cloned().collect(),
                            current_plan.http_listener_authentication(),
                        )
                        .await
                        .context("restore previous listeners")
                    {
                        rollback.push(error);
                    }
                    rollback.extend(
                        self.rollback_reload_network(&current, tproxy_applied, routes_applied)
                            .await,
                    );
                    return Err(reload_activation_failure(
                        error.context("prepare snapshot activation"),
                        rollback,
                    ));
                }
            };
            crate::runtime::observability::subscriber::set_runtime_log_size_limit(
                snap.general.log_file_size_limit_mb,
            );
            if self.profile_log_reload {
                match self.log_filter.reload(tracing_subscriber::EnvFilter::new(
                    snap.general.loglevel.env_filter(),
                )) {
                    Ok(()) => crate::runtime::observability::subscriber::set_runtime_log_verbose(
                        snap.general.loglevel == crate::runtime::general::LogLevel::Verbose,
                    ),
                    Err(error) => {
                        warn!(%error, "log filter reload failed; keeping the previous filter")
                    }
                }
            }
            self.transparent
                .reload_config
                .apply_hot_listeners(candidate_startup);
            if let Some(policy) = fallback_policy {
                self.events.publish(
                    "outbound.fallback",
                    serde_json::json!({ "revision": snap.revision, "policy": policy, "mode": "rule" }),
                );
            }
            fake_activation.commit();
            if let Err(error) = snap
                .router
                .inherit_temporary_rules(&current.router, &snap.profile)
            {
                warn!(%error, "discarding temporary rules incompatible with reloaded profile");
            }
            snap.engine.activate_adopted_sessions(&snap.dns);
            let previous = self.state.swap(snap);
            let active = self.state.load_full();
            activate_mtproto_runtime(&active);
            self.follow_network_metered_request(&active);
            self.group_tests.activate_revision(reload.revision);
            self.stores.store(Arc::clone(&candidate_stores));
            // No await separates activation from publishing its selected path.
            // A cancelled candidate build must never change active selection.
            *self
                .active_profile
                .lock()
                .unwrap_or_else(|error| error.into_inner()) = profile_path;
            (previous, selection_warnings)
        };
        self.record_snapshot_provider_loads(&self.current());
        // Abort previous hijack listeners so :53 can re-bind.
        prev.hijack.abort();
        // Live client connections keep the replaced snapshot alive, so its
        // engine may drop long after activation. Release its pooled
        // transports now: exclusive owners such as a Tailscale identity must
        // be free for the new engine, and streams keep their own sessions.
        prev.engine.retire();
        log_selection_warning_entries(&selection_warnings);
        if matches!(reason, SnapshotActivationReason::Profile { .. }) {
            self.queue_script_event("profile-reloaded", serde_json::json!({}));
        }
        if matches!(reason, SnapshotActivationReason::Network) {
            info!(revision = reload.revision, "network context activated");
        } else if matches!(
            reason,
            SnapshotActivationReason::Profile {
                scheduled_provider_refresh: true
            }
        ) {
            info!(
                revision = reload.revision,
                groups = reload.groups,
                leaves = reload.leaves,
                rules = reload.rules,
                "provider refresh activated"
            );
        } else {
            info!(
                revision = reload.revision,
                profile = %reload.profile,
                groups = reload.groups,
                leaves = reload.leaves,
                rules = reload.rules,
                "runtime reloaded"
            );
        }
        Ok(activation_plan.reload)
    }

    pub(in crate::runtime::control) async fn rollback_reload_network(
        &self,
        current: &RuntimeSnapshot,
        tproxy_applied: bool,
        routes_applied: bool,
    ) -> Vec<anyhow::Error> {
        let mut errors = Vec::new();
        let Some(gateway) = current.gateway.as_ref() else {
            if tproxy_applied || routes_applied {
                errors.push(anyhow::anyhow!(
                    "previous runtime snapshot has no gateway plan"
                ));
            }
            return errors;
        };
        if tproxy_applied && let Some(tproxy) = &self.transparent.tproxy {
            let profile = Arc::clone(&current.profile);
            let gateway = gateway.effective_plan();
            let result =
                run_blocking_manager(Arc::clone(tproxy), "Linux TPROXY manager", move |manager| {
                    manager.reconcile(&profile, &gateway)
                })
                .await
                .context("restore previous Linux TPROXY plan");
            if let Err(error) = result {
                errors.push(error);
            }
        }
        if routes_applied && let Some(routes) = &self.transparent.routes {
            let profile = Arc::clone(&current.profile);
            let gateway = gateway.effective_plan();
            let result =
                run_blocking_manager(Arc::clone(routes), "TUN route manager", move |manager| {
                    manager.reconcile(&profile, &gateway)
                })
                .await
                .context("restore previous TUN route plan");
            if let Err(error) = result {
                errors.push(error);
            }
        }
        errors
    }

    pub(in crate::runtime::control) async fn validate_profile_module_candidate_locked(
        &self,
        profile_path: &Path,
        installed_modules_dir: Option<&Path>,
        module_source_overrides: Option<&crate::profile::ModuleSourceOverrides>,
    ) -> Result<()> {
        let current = self.state.load_full();
        let revision = current
            .revision
            .checked_add(1)
            .context("runtime revision exhausted")?;
        let runtime_metrics = self.conn_log.runtime_metrics();
        let stores = self.current_stores();
        let gateway_config = self.transparent.gateway_config();
        let candidate = load_snapshot_at_revision(
            profile_path,
            Vec::new(),
            revision,
            &stores,
            &self.directories,
            SnapshotLoadOptions {
                gateway_config: gateway_config.as_deref(),
                listener_security: Some(&self.transparent.reload_config.active_listener_security),
                candidate_listener_security: Some(
                    &self.transparent.reload_config.candidate_listener_security,
                ),
                mtproto_port: self.transparent.reload_config.effective.mtproto_port,
                disable_skip_proxy: self.transparent.reload_config.disable_skip_proxy,
                transparent_hijack_port: self.transparent.reload_config.transparent_hijack_port,
                allow_stale_on_error: true,
                force_provider_refresh: false,
                policy_path_cache_only: true,
                remote_cache_only: false,
                remote_cache_writes: false,
                editor_source_directories: None,
                retain_profile_documents: false,
                refresh_geoip: false,
                cache_generation: None,
                provider_refresh_progress: None,
                require_complete_policy_paths: false,
                activate_runtime_state: false,
                activate_selection_state: false,
                remote_policy: Some(&current),
                reuse_geoip: None,
                reuse_script_store: None,
                bundled_geodata: Some(&self.bundled_geodata),
                installed_modules_dir,
                module_source_overrides,
                network: None,
                runtime_metrics: &runtime_metrics,
            },
        )
        .await?;
        reload_changes(&current, &candidate, &self.transparent.reload_config)?;
        Ok(())
    }

    pub(in crate::runtime::control) fn record_snapshot_provider_loads(
        &self,
        snapshot: &RuntimeSnapshot,
    ) {
        self.provider_items.retain_inventory(
            &self
                .external_provider_inventory(snapshot)
                .into_iter()
                .map(|provider| provider.id)
                .collect(),
        );
        self.record_provider_load_outcomes(snapshot, snapshot.take_provider_load_outcomes(), false);
    }

    test_support_fn! {
        pub(in crate::runtime::control) fn record_provider_load_outcomes(
            &self,
            snapshot: &RuntimeSnapshot,
            outcomes: Vec<ProviderLoadOutcome>,
            activation_failed: bool,
        ) {
            if outcomes.is_empty() || !std::ptr::eq(snapshot, self.current().as_ref()) {
                return;
            }
            let inventory = self.external_provider_inventory(snapshot);
            for outcome in outcomes {
                if activation_failed && outcome.error.is_none() {
                    continue;
                }
                for provider in inventory.iter().filter(|provider| {
                    provider.source == outcome.source
                        && match outcome.kind.as_str() {
                            "policy-path" => provider.type_name == "policy-group",
                            "geoip" => matches!(provider.type_name.as_str(), "geoip" | "asn"),
                            kind => kind == provider.type_name,
                        }
                }) {
                    self.provider_items
                        .finish_loaded(&provider.id, outcome.error.clone());
                }
            }
        }
    }
}
