use std::sync::OnceLock;

pub(super) struct PlatformDetails {
    pub os_version: Option<String>,
    pub device_model: Option<String>,
}

pub(super) fn details() -> &'static PlatformDetails {
    static DETAILS: OnceLock<PlatformDetails> = OnceLock::new();
    DETAILS.get_or_init(load_details)
}

#[cfg(target_os = "macos")]
fn load_details() -> PlatformDetails {
    let os_version = sysctl_value("kern.osproductversion").map(|version| {
        if let Some(build) = sysctl_value("kern.osversion") {
            format!("{version} ({build})")
        } else {
            version
        }
    });
    PlatformDetails {
        os_version,
        device_model: sysctl_value("hw.model"),
    }
}

#[cfg(target_os = "macos")]
fn sysctl_value(key: &str) -> Option<String> {
    let output = std::process::Command::new("/usr/sbin/sysctl")
        .args(["-n", key])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    nonempty_value(std::str::from_utf8(&output.stdout).ok()?)
}

#[cfg(target_os = "linux")]
fn load_details() -> PlatformDetails {
    PlatformDetails {
        os_version: std::fs::read_to_string("/proc/sys/kernel/osrelease")
            .ok()
            .and_then(|value| nonempty_value(&value)),
        device_model: std::fs::read_to_string("/sys/class/dmi/id/product_name")
            .ok()
            .and_then(|value| nonempty_value(&value)),
    }
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn load_details() -> PlatformDetails {
    PlatformDetails {
        os_version: None,
        device_model: None,
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn nonempty_value(value: &str) -> Option<String> {
    let value = value.trim();
    (!value.is_empty()).then(|| value.to_owned())
}

#[cfg(test)]
mod tests {
    #[test]
    fn platform_metadata_does_not_return_empty_values() {
        let details = super::details();
        assert!(
            details
                .os_version
                .as_ref()
                .is_none_or(|value| !value.is_empty())
        );
        assert!(
            details
                .device_model
                .as_ref()
                .is_none_or(|value| !value.is_empty())
        );
        #[cfg(target_os = "macos")]
        {
            assert!(details.os_version.is_some());
            assert!(details.device_model.is_some());
        }
    }
}
