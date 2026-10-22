use super::TunDeviceConfig;
#[cfg(target_os = "macos")]
use anyhow::Context;
use anyhow::{Result, ensure};

fn require_forwarding(enabled: bool, switch: &str) -> Result<()> {
    ensure!(
        enabled,
        "IPv4 forwarding is disabled; enable {switch} before enabling gateway clients"
    );
    Ok(())
}

#[cfg(any(windows, test))]
fn check_interfaces(
    interfaces: &[String],
    tun: &str,
    mut read: impl FnMut(&str) -> Result<bool>,
) -> Result<()> {
    for name in interfaces
        .iter()
        .map(String::as_str)
        .chain(std::iter::once(tun))
    {
        require_forwarding(
            read(name)?,
            &format!("ForwardingEnabled on interface `{name}` (IPv4)"),
        )?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub(super) fn check_ipv4_forwarding(
    ipv4: bool,
    _: &[String],
    _: Option<&TunDeviceConfig>,
) -> Result<()> {
    if !ipv4 {
        return Ok(());
    }
    let mut value: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&value);
    let result = unsafe {
        libc::sysctlbyname(
            c"net.inet.ip.forwarding".as_ptr(),
            (&raw mut value).cast(),
            &mut length,
            std::ptr::null_mut(),
            0,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error()).context("read net.inet.ip.forwarding");
    }
    ensure!(
        length == std::mem::size_of_val(&value),
        "invalid net.inet.ip.forwarding value"
    );
    require_forwarding(value == 1, "net.inet.ip.forwarding=1")
}

#[cfg(windows)]
pub(super) fn check_ipv4_forwarding(
    ipv4: bool,
    interfaces: &[String],
    tun: Option<&TunDeviceConfig>,
) -> Result<()> {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        ConvertInterfaceAliasToLuid, GetIpInterfaceEntry, MIB_IPINTERFACE_ROW,
    };
    use windows_sys::Win32::Networking::WinSock::AF_INET;
    if !ipv4 {
        return Ok(());
    }
    ensure!(tun.is_some(), "Windows gateway requires a TUN interface");
    check_interfaces(
        interfaces,
        crate::runtime::embedded_tun::WINDOWS_TUN_ADAPTER,
        |name| {
            let alias: Vec<u16> = name.encode_utf16().chain(Some(0)).collect();
            let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
            row.Family = AF_INET;
            let error =
                unsafe { ConvertInterfaceAliasToLuid(alias.as_ptr(), &mut row.InterfaceLuid) };
            ensure!(
                error == 0,
                "resolve gateway interface `{name}`: OS error {error}"
            );
            let error = unsafe { GetIpInterfaceEntry(&mut row) };
            ensure!(
                error == 0,
                "read IPv4 gateway interface `{name}`: OS error {error}"
            );
            Ok(row.ForwardingEnabled)
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn windows_requires_both_physical_and_tun_forwarding() {
        for missing in [None, Some("mock-lan"), Some("mock-tun")] {
            let mut read = Vec::new();
            let result = check_interfaces(&["mock-lan".into()], "mock-tun", |name| {
                read.push(name.to_string());
                Ok(Some(name) != missing)
            });
            if let Some(missing) = missing {
                assert!(result.unwrap_err().to_string().contains(missing));
            } else {
                result.unwrap();
                assert_eq!(read, ["mock-lan", "mock-tun"]);
            }
        }
    }
    #[test]
    fn disabled_forwarding_identifies_the_required_switch() {
        for switch in [
            "net.inet.ip.forwarding=1",
            "ForwardingEnabled on interface `mock-lan` (IPv4)",
            "ForwardingEnabled on interface `mock-tun` (IPv4)",
        ] {
            assert!(require_forwarding(true, switch).is_ok());
            assert!(
                require_forwarding(false, switch)
                    .unwrap_err()
                    .to_string()
                    .contains(switch)
            );
        }
    }
}
