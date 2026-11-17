use super::{ControlPlane, RuntimeSnapshot};
use crate::runtime::provider::refresh::ProviderLoadOutcome;
use crate::runtime::{
    ControlProviderAvailability, ControlProviders, ControlReadinessCheck, ControlReadinessStatus,
};

pub(super) fn check(providers: &ControlProviders) -> ControlReadinessCheck {
    let problems: Vec<_> = providers
        .providers
        .iter()
        .filter(|row| {
            !row.refreshing
                && (row.last_refresh_error.is_some()
                    || row.status == "missing"
                    || row.availability == Some(ControlProviderAvailability::Missing))
        })
        .collect();
    let reason = if providers.providers.is_empty() {
        "provider_refresh_not_configured"
    } else if problems.iter().any(|row| row.last_refresh_error.is_some()) {
        "provider_refresh_failed"
    } else if !problems.is_empty() {
        "provider_resources_missing"
    } else if providers.refreshing || providers.providers.iter().any(|row| row.refreshing) {
        "provider_refresh_in_progress"
    } else {
        "provider_refresh_healthy"
    };
    ControlReadinessCheck {
        name: "providers".into(),
        status: if problems.is_empty() {
            ControlReadinessStatus::Ready
        } else {
            ControlReadinessStatus::Degraded
        },
        reason: reason.into(),
        expected: Some(providers.providers.len()),
        active: Some(providers.providers.len() - problems.len()),
    }
}

impl ControlPlane {
    pub(super) fn record_snapshot_provider_loads(&self, snapshot: &RuntimeSnapshot) {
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
        pub(super) fn record_provider_load_outcomes(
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn row(id: &str) -> crate::runtime::ControlProvider {
        serde_json::from_value(
            json!({"id":id,"type":"ruleset","source":"https://example.test/mock-list",
            "source_kind":"remote","status":"ready","availability":"available","freshness":"fresh",
            "update_interval_seconds":0}),
        )
        .unwrap()
    }

    #[test]
    fn readiness_counts_current_resources_and_defers_refreshing_problems() {
        let mut providers = ControlProviders {
            schema_version: 1,
            ok: true,
            refreshing: false,
            providers: vec![row("mock-a"), row("mock-b"), row("mock-c")],
        };
        providers.providers[0].last_refresh_error = Some("Mock failure".into());
        let failed = check(&providers);
        assert_eq!(failed.status, ControlReadinessStatus::Degraded);
        assert_eq!(failed.reason, "provider_refresh_failed");
        assert_eq!((failed.active, failed.expected), (Some(2), Some(3)));
        providers.providers[0].refreshing = true;
        let busy = check(&providers);
        assert_eq!(busy.status, ControlReadinessStatus::Ready);
        assert_eq!(busy.reason, "provider_refresh_in_progress");
        assert_eq!((busy.active, busy.expected), (Some(3), Some(3)));
        providers.providers[0].refreshing = false;
        providers.providers[0].last_refresh_error = None;
        providers.providers[1].availability = Some(ControlProviderAvailability::Missing);
        assert_eq!(check(&providers).reason, "provider_resources_missing");
        providers.providers[1].availability = None;
        providers.providers[1].status = "missing".into();
        assert_eq!(check(&providers).active, Some(2));
        providers.providers.clear();
        let empty = check(&providers);
        assert_eq!(empty.reason, "provider_refresh_not_configured");
        assert_eq!(empty.status, ControlReadinessStatus::Ready);
        assert_eq!((empty.active, empty.expected), (Some(0), Some(0)));
    }
}
