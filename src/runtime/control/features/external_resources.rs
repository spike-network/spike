//! Compatible external-resource views over the native inventory and refresh path.

use crate::runtime::{ControlProvider, ControlProviderAvailability};
use serde_json::{Value, json};

pub(super) fn resource_key(body: &Value) -> Result<&str, &'static str> {
    body.get("key")
        .and_then(Value::as_str)
        .filter(|key| !key.is_empty())
        .ok_or("key is required")
}

pub(super) fn resource_defines(providers: Vec<ControlProvider>) -> Value {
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
