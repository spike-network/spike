//! External resource views, provider health recording, and module update task dispatch on [`ControlPlane`].

use super::super::external_resources::resource_defines;
use super::super::module_tasks::StartError;
use super::super::{
    ControlPlane, ProviderRefreshRequestError, RuntimeSnapshot, bounded_provider_refresh_error,
};
use crate::runtime::ControlProviderRefreshItem;
use crate::runtime::ControlProviderRefreshItemStatus::{Failed, Succeeded};
use crate::runtime::provider::refresh::ProviderLoadOutcome;
use futures_util::FutureExt;
use serde_json::{Map, Value, json};
use spike_control_types::{
    ControlModuleUpdateRequest, ControlModuleUpdateTask, ControlModuleUpdateTasks,
};
use std::collections::BTreeMap;
use std::panic::AssertUnwindSafe;
use std::sync::{Arc, Mutex};

impl ControlPlane {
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

    pub fn module_update_tasks(&self) -> ControlModuleUpdateTasks {
        self.module_updates.list(self.events.namespace())
    }

    pub fn start_embedded_module_update(
        self: &Arc<Self>,
        request: ControlModuleUpdateRequest,
    ) -> anyhow::Result<ControlModuleUpdateTask> {
        self.start_module_update(request).map_err(|error| {
            anyhow::anyhow!(match error {
                StartError::Invalid => "invalid module operation ID or changes",
                StartError::Namespace => "module task namespace changed; request not accepted",
                StartError::Identity => "module operation ID already belongs to different changes",
                StartError::Busy => "module update busy; request not accepted",
            })
        })
    }

    pub(in crate::runtime::control) fn start_module_update(
        self: &Arc<Self>,
        request: ControlModuleUpdateRequest,
    ) -> Result<ControlModuleUpdateTask, StartError> {
        let (task, guard) = self
            .module_updates
            .start(self.events.namespace(), &request)?;
        let Some(guard) = guard else { return Ok(task) };
        let plane = Arc::clone(self);
        let profile = self.active_profile_path();
        tokio::spawn(async move {
            let _guard = guard;
            let result = AssertUnwindSafe(plane.update_modules(&request.changes, Some(&profile)))
                .catch_unwind()
                .await;
            // The code names the failure category without parser/profile/URL
            // details, so it is safe to keep alongside the generic text.
            let error_code = match &result {
                Ok(Ok(value)) => value
                    .get("code")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                Ok(Err(error)) => crate::runtime::user_error::status_error_code(error),
                Err(_) => None,
            };
            let error = match result {
                Ok(Ok(value)) if value.get("error").is_none() => None,
                // Do not retain parser/profile/URL details in an operation journal.
                Ok(_) => Some(
                    "Module update failed; inspect current module and runtime state".to_owned(),
                ),
                Err(_) => Some(
                    "Module update was interrupted by an internal error; inspect current state"
                        .to_owned(),
                ),
            };
            plane.module_updates.finish(&request.id, error, error_code);
        });
        Ok(task)
    }

    pub(crate) fn surge_external_resources(&self) -> Value {
        resource_defines(self.list_providers().providers)
    }

    pub(crate) async fn surge_external_resources_update(
        self: &Arc<Self>,
        key: &str,
    ) -> Result<Value, ProviderRefreshRequestError> {
        let inventory = self.list_providers().providers;
        if key != "all" && !inventory.iter().any(|provider| provider.id == key) {
            return Err(ProviderRefreshRequestError::NotFound);
        }
        if !inventory.iter().any(|provider| {
            provider.source_kind == "remote" && (key == "all" || provider.id == key)
        }) {
            return Ok(json!({}));
        }
        let results = Arc::new(Mutex::new(
            BTreeMap::<String, ControlProviderRefreshItem>::new(),
        ));
        let recorded = Arc::clone(&results);
        let progress = move |item: ControlProviderRefreshItem| {
            recorded
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .insert(item.provider_id.clone(), item);
        };
        let result = self
            .force_refresh_providers_request_with_progress(
                (key != "all").then_some(key),
                Some(&progress),
                true,
            )
            .await;
        let fallback = match result {
            Ok(_) => None,
            Err(error @ ProviderRefreshRequestError::Failed(_)) => {
                Some(bounded_provider_refresh_error(&error))
            }
            Err(error) => return Err(error),
        };
        let results = results
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut response = Map::new();
        for (id, item) in results.iter() {
            let outcome = match item.status {
                Succeeded => "success".to_owned(),
                Failed => item
                    .error
                    .clone()
                    .or_else(|| fallback.clone())
                    .unwrap_or_else(|| "resource update failed".into()),
                _ => fallback.clone().unwrap_or_else(|| "success".into()),
            };
            response.insert(id.clone(), Value::String(outcome));
        }
        Ok(Value::Object(response))
    }
}
