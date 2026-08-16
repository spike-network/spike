//! Immutable effective gateway-device names with atomic Control API overrides.

use crate::profile::{DeviceMapping, normalize_mac_address, validate_device_name};
use crate::runtime::client_metadata::ClientMetadata;
use anyhow::{Result, bail};
use arc_swap::ArcSwap;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DeviceRecord {
    pub(crate) mac_address: String,
    pub(crate) name: String,
    pub(crate) source: &'static str,
}

#[derive(Debug)]
struct DeviceSnapshot {
    names: BTreeMap<String, String>,
    records: Vec<DeviceRecord>,
}

#[derive(Debug)]
pub(crate) struct DeviceRegistry {
    profile: Arc<BTreeMap<String, String>>,
    effective: ArcSwap<DeviceSnapshot>,
}

impl DeviceRegistry {
    pub(crate) fn new(
        profile: Vec<DeviceMapping>,
        overrides: &BTreeMap<String, String>,
    ) -> Result<Arc<Self>> {
        let profile = Arc::new(
            profile
                .into_iter()
                .map(|device| (device.mac_address, device.name))
                .collect(),
        );
        let effective = build_snapshot(&profile, overrides)?;
        Ok(Arc::new(Self {
            profile,
            effective: ArcSwap::from_pointee(effective),
        }))
    }

    pub(crate) fn enrich(&self, metadata: &mut ClientMetadata) {
        metadata.device_name = metadata
            .mac_address
            .as_ref()
            .and_then(|address| self.effective.load().names.get(address).cloned());
    }

    pub(crate) fn records(&self) -> Vec<DeviceRecord> {
        self.effective.load().records.clone()
    }

    pub(crate) fn replace_overrides(&self, overrides: &BTreeMap<String, String>) -> Result<()> {
        let effective = build_snapshot(&self.profile, overrides)?;
        self.effective.store(Arc::new(effective));
        Ok(())
    }

    pub(crate) fn validate_overrides(&self, overrides: &BTreeMap<String, String>) -> Result<()> {
        build_snapshot(&self.profile, overrides).map(|_| ())
    }
}

fn build_snapshot(
    profile: &BTreeMap<String, String>,
    overrides: &BTreeMap<String, String>,
) -> Result<DeviceSnapshot> {
    let mut names = profile.clone();
    let mut sources = profile
        .keys()
        .map(|address| (address.clone(), "profile"))
        .collect::<BTreeMap<_, _>>();
    for (address, name) in overrides {
        let Some(canonical) = normalize_mac_address(address) else {
            bail!("invalid device override MAC address `{address}`");
        };
        if canonical != *address {
            bail!("device override MAC address `{address}` is not canonical");
        }
        validate_device_name(name)?;
        names.insert(address.clone(), name.clone());
        sources.insert(address.clone(), "override");
    }
    let mut unique_names = BTreeSet::new();
    for (address, name) in &names {
        if !unique_names.insert(name.clone()) {
            bail!("effective device name `{name}` is assigned to multiple MAC addresses");
        }
        if normalize_mac_address(address).as_deref() != Some(address.as_str()) {
            bail!("invalid effective device MAC address `{address}`");
        }
    }
    let records = names
        .iter()
        .map(|(address, name)| DeviceRecord {
            mac_address: address.clone(),
            name: name.clone(),
            source: sources[address],
        })
        .collect();
    Ok(DeviceSnapshot { names, records })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn override_wins_for_the_same_mac() {
        let registry = DeviceRegistry::new(
            vec![DeviceMapping {
                name: "Profile name".into(),
                mac_address: "02:00:00:00:00:10".into(),
            }],
            &BTreeMap::from([("02:00:00:00:00:10".into(), "Override name".into())]),
        )
        .unwrap();
        let mut metadata = ClientMetadata {
            mac_address: Some("02:00:00:00:00:10".into()),
            device_name: None,
            lookup: "matched".into(),
        };
        registry.enrich(&mut metadata);
        assert_eq!(metadata.device_name.as_deref(), Some("Override name"));
        assert_eq!(registry.records()[0].source, "override");
    }

    #[test]
    fn duplicate_effective_name_is_rejected() {
        let result = DeviceRegistry::new(
            vec![DeviceMapping {
                name: "Living Room".into(),
                mac_address: "02:00:00:00:00:10".into(),
            }],
            &BTreeMap::from([("02:00:00:00:00:11".into(), "Living Room".into())]),
        );
        assert!(result.is_err());
    }
}
