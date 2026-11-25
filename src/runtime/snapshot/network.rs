//! Rebind a loaded configuration without reading or refreshing its sources.

use super::*;
use anyhow::{Context, Result};

impl RuntimeSnapshot {
    pub(crate) async fn with_network_context(
        &self,
        network: crate::profile::SubnetNetwork,
        stores: &RuntimeStores,
        directories: &crate::runtime::RuntimeDirectories,
        metrics: Arc<crate::runtime::stats::RuntimeMetrics>,
        transparent_hijack_port: Option<u16>,
    ) -> Result<Arc<Self>> {
        let revision = self
            .revision
            .checked_add(1)
            .context("runtime revision exhausted")?;
        let network = Arc::new(network);
        let setting = crate::runtime::ssid_setting::ResolvedNetworkSetting::from_profile(
            &self.profile,
            Some(&network),
        )?;
        let upstreams = crate::runtime::dns::DnsConfig::from_general_with_network(
            &self.profile,
            &self.general,
            setting.as_ref().map(|value| &value.setting.overrides),
        )?;
        // Retain loaded Host mappings and the pre-capture physical resolver.
        let mut cfg = self.dns.config().clone();
        cfg.network_context = Some(Arc::clone(&network));
        cfg.servers = upstreams.servers;
        cfg.encrypted = upstreams.encrypted;
        cfg.encrypted_configured = upstreams.encrypted_configured;
        cfg.use_system_resolvers = upstreams.use_system_resolvers;
        cfg.tfo_override = upstreams.tfo_override;
        cfg.validate_capture_dns_endpoints()?;
        let mut table = self.engine.table().clone();
        for group in table.groups.values_mut() {
            group.subnet_network = Some(Arc::clone(&network));
        }
        let engine = PolicyEngine::with_runtime_context(
            table,
            self.engine
                .dial_options()
                .with_tfo_override(upstreams.tfo_override),
            metrics,
            directories.clone(),
        );
        let scripts = self.scripts.fork_for_network(revision);
        let router = Arc::new(self.router.fork_for_network(
            Arc::clone(&network),
            Arc::clone(&scripts) as Arc<dyn crate::runtime::router::RuleScriptEvaluator>,
            &self.profile,
        )?);
        engine.attach_datagram_opener(crate::runtime::udp_relay::datagram_opener());
        engine.attach_runtime_router(super::policy_router(&router, &self.geoip));
        let dns = DnsResolver::new_persistent_with_outbound(
            cfg,
            Arc::clone(&router),
            Arc::clone(&engine),
            Arc::clone(&self.geoip),
            Arc::clone(&stores.fake_ip),
            Some(&self.dns),
        )
        .await;
        let panels = crate::runtime::panel::Panels::from_profile(
            &self.profile,
            &scripts,
            Some(&self.panels),
        )?;
        let hijack =
            crate::runtime::dns::spawn_hijack_servers(Arc::clone(&dns), transparent_hijack_port);
        Ok(Arc::new(Self {
            remote_include_resources: self.remote_include_resources.clone(),
            cache_generation: None,
            revision,
            profile: Arc::clone(&self.profile),
            ruleset_resources: self.ruleset_resources.clone(),
            ruleset_source_references: self.ruleset_source_references.clone(),
            ruleset_content_binding: self.ruleset_content_binding,
            remote_profile_documents: self.remote_profile_documents.clone(),
            remote_rule_documents: self.remote_rule_documents.clone(),
            general: Arc::clone(&self.general),
            network_setting: setting,
            network_context: Some(network),
            router,
            engine,
            dns,
            geoip: Arc::clone(&self.geoip),
            process_metadata: Arc::clone(&self.process_metadata),
            client_metadata: Arc::clone(&self.client_metadata),
            devices: Arc::clone(&self.devices),
            gateway: self.gateway.clone(),
            profile_path: self.profile_path.clone(),
            loaded_at_unix: self.loaded_at_unix,
            hijack,
            mtproto: self.mtproto.clone(),
            port_forwarding: Arc::clone(&self.port_forwarding),
            control_tls: self.control_tls.clone(),
            selection_warnings: Vec::new(),
            provider_refresh: self.provider_refresh,
            testing: self.testing.clone(),
            http_inspect: Arc::clone(&self.http_inspect),
            ip_rewrite: Arc::clone(&self.ip_rewrite),
            scripts,
            panels,
            reload_facts: Default::default(),
        }))
    }
}
