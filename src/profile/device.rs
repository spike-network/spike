//! Static gateway device names keyed by canonical MAC address.

use crate::profile::{Entry, Profile};
use anyhow::{Result, bail};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_DEVICES: usize = 4096;
pub const MAX_DEVICE_NAME_BYTES: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceMapping {
    pub name: String,
    pub mac_address: String,
}

pub fn parse_devices(profile: &Profile) -> Result<Vec<DeviceMapping>> {
    let mut devices = Vec::new();
    let mut names = BTreeSet::new();
    let mut addresses = BTreeMap::new();
    for section in profile.sections_named("Device") {
        for entry in &section.entries {
            let Entry::Named {
                name, body, line, ..
            } = entry
            else {
                bail!(
                    "[Device] line {} must use `name = MAC-ADDRESS`",
                    entry.line()
                );
            };
            let name = name.trim();
            validate_device_name(name)?;
            let Some(mac_address) = normalize_mac_address(body.trim()) else {
                bail!("[Device] line {line} has an invalid MAC address");
            };
            if !names.insert(name.to_string()) {
                bail!("duplicate [Device] name `{name}` at line {line}");
            }
            if let Some(previous) = addresses.insert(mac_address.clone(), name.to_string()) {
                bail!(
                    "[Device] MAC address `{mac_address}` is assigned to both `{previous}` and `{name}`"
                );
            }
            devices.push(DeviceMapping {
                name: name.to_string(),
                mac_address,
            });
            if devices.len() > MAX_DEVICES {
                bail!("[Device] supports at most {MAX_DEVICES} entries");
            }
        }
    }
    Ok(devices)
}

pub fn validate_device_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("device name must not be empty");
    }
    if name.len() > MAX_DEVICE_NAME_BYTES {
        bail!("device name exceeds {MAX_DEVICE_NAME_BYTES} bytes");
    }
    if name.chars().any(char::is_control) {
        bail!("device name must not contain control characters");
    }
    Ok(())
}

pub fn normalize_mac_address(value: &str) -> Option<String> {
    let mut bytes = [0_u8; 6];
    let mut parts = value.split(':');
    for byte in &mut bytes {
        let part = parts.next()?;
        if part.len() != 2 {
            return None;
        }
        *byte = u8::from_str_radix(part, 16).ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(format!(
        "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::ParseOptions;

    #[test]
    fn parses_static_device_mapping() {
        let profile = crate::profile::parse_str(
            "[Device]\nLiving Room = 02:00:00:00:00:10\n",
            &ParseOptions::default(),
        )
        .unwrap();
        assert_eq!(
            parse_devices(&profile).unwrap(),
            vec![DeviceMapping {
                name: "Living Room".into(),
                mac_address: "02:00:00:00:00:10".into(),
            }]
        );
    }

    #[test]
    fn rejects_duplicate_names_and_addresses() {
        for profile in [
            "[Device]\nLiving Room = 02:00:00:00:00:10\nLiving Room = 02:00:00:00:00:11\n",
            "[Device]\nLiving Room = 02:00:00:00:00:10\nOffice = 02:00:00:00:00:10\n",
        ] {
            let profile = crate::profile::parse_str(profile, &ParseOptions::default()).unwrap();
            assert!(parse_devices(&profile).is_err());
        }
    }
}
