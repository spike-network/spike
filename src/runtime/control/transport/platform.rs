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

/// Reads the servicing build from the registry: version APIs are shimmed
/// for unmanifested hosts, and `ProductName` still says Windows 10 on 11.
#[cfg(windows)]
fn load_details() -> PlatformDetails {
    const CURRENT_VERSION: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let major = registry_dword(CURRENT_VERSION, "CurrentMajorVersionNumber");
    let minor = registry_dword(CURRENT_VERSION, "CurrentMinorVersionNumber");
    let build = registry_string(CURRENT_VERSION, "CurrentBuildNumber");
    let os_version = match (major, minor, build) {
        (Some(major), Some(minor), Some(build)) => {
            let mut version = format!("{major}.{minor}.{build}");
            if let Some(revision) = registry_dword(CURRENT_VERSION, "UBR") {
                version.push_str(&format!(".{revision}"));
            }
            Some(match registry_string(CURRENT_VERSION, "DisplayVersion") {
                Some(release) => format!("{version} ({release})"),
                None => version,
            })
        }
        _ => None,
    };
    PlatformDetails {
        os_version,
        device_model: registry_string(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName"),
    }
}

#[cfg(windows)]
fn registry_dword(key: &str, value: &str) -> Option<u32> {
    use windows_sys::Win32::System::Registry::RRF_RT_REG_DWORD;
    let mut data = 0u32;
    let mut size = std::mem::size_of::<u32>() as u32;
    registry_value(
        key,
        value,
        RRF_RT_REG_DWORD,
        (&mut data as *mut u32).cast(),
        &mut size,
    )
    .then_some(data)
}

#[cfg(windows)]
fn registry_string(key: &str, value: &str) -> Option<String> {
    use windows_sys::Win32::System::Registry::RRF_RT_REG_SZ;
    let mut data = [0u16; 256];
    let mut size = std::mem::size_of_val(&data) as u32;
    if !registry_value(
        key,
        value,
        RRF_RT_REG_SZ,
        data.as_mut_ptr().cast(),
        &mut size,
    ) {
        return None;
    }
    let units = &data[..size as usize / 2];
    let end = units
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(units.len());
    nonempty_value(&String::from_utf16_lossy(&units[..end]))
}

#[cfg(windows)]
fn registry_value(
    key: &str,
    value: &str,
    kind: windows_sys::Win32::System::Registry::REG_ROUTINE_FLAGS,
    data: *mut core::ffi::c_void,
    size: &mut u32,
) -> bool {
    use windows_sys::Win32::{
        Foundation::ERROR_SUCCESS,
        System::Registry::{HKEY_LOCAL_MACHINE, RegGetValueW},
    };
    let key = wide(key);
    let value = wide(value);
    // Both names are NUL-terminated, and `size` describes the caller's buffer;
    // RegGetValueW NUL-terminates strings it returns within that size.
    unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            key.as_ptr(),
            value.as_ptr(),
            kind,
            std::ptr::null_mut(),
            data,
            size,
        ) == ERROR_SUCCESS
    }
}

#[cfg(windows)]
fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(not(any(target_os = "macos", target_os = "linux", windows)))]
fn load_details() -> PlatformDetails {
    PlatformDetails {
        os_version: None,
        device_model: None,
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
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
