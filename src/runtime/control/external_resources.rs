//! Compatible external-resource views over the native inventory and refresh path.

use super::{ControlPlane, ProviderRefreshRequestError, bounded_provider_refresh_error};
use crate::runtime::ControlProviderRefreshItemStatus::{Failed, Succeeded};
use crate::runtime::{ControlProvider, ControlProviderAvailability, ControlProviderRefreshItem};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

pub(super) fn resource_key(body: &Value) -> Result<&str, &'static str> {
    body.get("key")
        .and_then(Value::as_str)
        .filter(|key| !key.is_empty())
        .ok_or("key is required")
}

fn resource_defines(providers: Vec<ControlProvider>) -> Value {
    let mut defines = Vec::new();
    for provider in providers {
        for reference in &provider.references {
            let local = provider.source_kind == "local";
            let mut row = json!({
                "path": provider.source,
                "type": reference.type_name,
                "key": provider.id,
                "local": local,
                "ready": provider.availability == Some(ControlProviderAvailability::Available),
                "updating": provider.refreshing,
                "fromModule": reference.from_module,
            });
            if !local {
                row["updatedAt"] = json!(provider.last_updated_unix.unwrap_or(0));
            }
            if let Some(error) = &provider.last_refresh_error {
                row["error"] = json!(error);
            }
            defines.push(row);
        }
    }
    json!({"defines": defines})
}

impl ControlPlane {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn provider() -> ControlProvider {
        serde_json::from_value(json!({
            "id": "ruleset-fixture",
            "type": "ruleset",
            "source": "https://rules.example.test/shared.list",
            "source_kind": "remote",
            "status": "refreshing",
            "availability": "available",
            "refreshing": true,
            "last_updated_unix": 123,
            "update_interval_seconds": 3600,
            "references": [
                {"type": "ruleset", "from_module": null},
                {"type": "domainset", "from_module": "Alpha"}
            ],
            "last_refresh_error": "mock update failure"
        }))
        .unwrap()
    }

    #[test]
    fn compatible_resource_rows_keep_paired_origins_and_refresh_availability() {
        let result = resource_defines(vec![provider()]);
        let rows = result["defines"].as_array().unwrap();
        assert_eq!(rows.len(), 2);
        for row in rows {
            assert_eq!(row["key"], "ruleset-fixture");
            assert_eq!(row["ready"], true);
            assert_eq!(row["updating"], true);
            assert_eq!(row["updatedAt"], 123);
            assert_eq!(row["local"], false);
            assert_eq!(row["error"], "mock update failure");
        }
        assert_eq!(rows[0]["type"], "ruleset");
        assert_eq!(rows[0]["fromModule"], Value::Null);
        assert_eq!(rows[1]["type"], "domainset");
        assert_eq!(rows[1]["fromModule"], "Alpha");
    }

    #[test]
    fn local_resources_omit_download_dates_and_missing_remote_resources_use_zero() {
        let mut resource = provider();
        resource.source_kind = "local".into();
        resource.refreshing = false;
        resource.status = "ready".into();
        resource.last_refresh_error = None;
        let result = resource_defines(vec![resource.clone()]);
        for row in result["defines"].as_array().unwrap() {
            assert_eq!(row["local"], true);
            assert_eq!(row["updating"], false);
            assert!(row.get("updatedAt").is_none());
            assert!(row.get("error").is_none());
        }
        resource.source_kind = "remote".into();
        resource.status = "missing".into();
        resource.availability = Some(ControlProviderAvailability::Missing);
        resource.last_updated_unix = None;
        let result = resource_defines(vec![resource]);
        for row in result["defines"].as_array().unwrap() {
            assert_eq!(row["ready"], false);
            assert_eq!(row["updatedAt"], 0);
        }
        assert_eq!(resource_defines(Vec::new()), json!({"defines": []}));
    }

    #[test]
    fn update_key_requires_a_nonempty_string() {
        assert_eq!(resource_key(&json!({"key": "all"})), Ok("all"));
        assert_eq!(
            resource_key(&json!({"key": "resource-id"})),
            Ok("resource-id")
        );
        for body in [
            json!({}),
            json!({"key": null}),
            json!({"key": 1}),
            json!({"key": ""}),
        ] {
            assert!(resource_key(&body).is_err());
        }
    }
}
