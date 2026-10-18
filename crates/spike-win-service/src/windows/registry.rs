//! Registry-backed state: the recovery journal and the catch-all name
//! resolution policy rule that sends every query to the TUN resolver.

use super::wide;
use crate::plan::DNS_SERVER;
use crate::session::Journal;
use anyhow::{Context, Result, ensure};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, NO_ERROR, WIN32_ERROR};
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_READ, KEY_SET_VALUE, KEY_WRITE, REG_BINARY,
    REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_OPTION_NON_VOLATILE, REG_SAM_FLAGS, REG_SZ,
    REG_VALUE_TYPE, RRF_RT_REG_BINARY, RRF_RT_REG_DWORD, RRF_RT_REG_MULTI_SZ, RRF_RT_REG_SZ,
    RegCloseKey, RegCreateKeyExW, RegDeleteKeyW, RegDeleteValueW, RegFlushKey, RegGetValueW,
    RegOpenKeyExW, RegQueryInfoKeyW, RegSetValueExW,
};

const SERVICE_KEY: &str = r"SOFTWARE\Spike\Service";
const RECOVERY_VALUE: &str = "Recovery";
const MAX_JOURNAL_BYTES: u32 = 512 * 1024;
const RULE_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{6152A1D0-3B7E-4C25-9F4A-8E1D2C3B4A5F}";
/// Rules here come from Group Policy and replace every local rule.
const GROUP_POLICY_RULES: &str =
    r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\DnsPolicyConfig";
/// The rule's servers override every other DNS configuration.
const OVERRIDE_DNS: u32 = 8;
const RULE_VERSION: u32 = 2;
/// The namespace `.`, as a REG_MULTI_SZ.
const RULE_NAME: [u16; 3] = [b'.' as u16, 0, 0];
const EVENT_SOURCE_KEY: &str = r"SYSTEM\CurrentControlSet\Services\EventLog\Application\";

fn check(status: WIN32_ERROR, what: &str) -> Result<()> {
    ensure!(
        status == NO_ERROR,
        "{what}: {}",
        std::io::Error::from_raw_os_error(status as i32)
    );
    Ok(())
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: the key was opened by this module and is closed once.
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    fn create(path: &str) -> Result<Self> {
        let path = wide(path);
        let mut key = std::ptr::null_mut();
        // SAFETY: `path` is terminated; the key is closed on drop.
        let status = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_READ | KEY_WRITE,
                std::ptr::null(),
                &mut key,
                std::ptr::null_mut(),
            )
        };
        check(status, "create registry key")?;
        Ok(Self(key))
    }

    fn open(path: &str, access: REG_SAM_FLAGS) -> Result<Option<Self>> {
        let path = wide(path);
        let mut key = std::ptr::null_mut();
        // SAFETY: `path` is terminated; the key is closed on drop.
        let status =
            unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, path.as_ptr(), 0, access, &mut key) };
        if status == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check(status, "open registry key")?;
        Ok(Some(Self(key)))
    }

    fn set(&self, name: &str, kind: REG_VALUE_TYPE, data: &[u8]) -> Result<()> {
        let name = wide(name);
        // SAFETY: `name` is terminated and `data` is valid for its length.
        let status = unsafe {
            RegSetValueExW(
                self.0,
                name.as_ptr(),
                0,
                kind,
                data.as_ptr(),
                data.len() as u32,
            )
        };
        check(status, "write registry value")
    }

    fn set_string(&self, name: &str, value: &str) -> Result<()> {
        self.set(name, REG_SZ, &utf16_bytes(&wide(value)))
    }

    fn set_dword(&self, name: &str, value: u32) -> Result<()> {
        self.set(name, REG_DWORD, &value.to_le_bytes())
    }

    /// A value's data, or `None` when it does not exist.
    fn get(&self, name: &str, flags: u32, limit: u32) -> Result<Option<Vec<u8>>> {
        let name = wide(name);
        let mut size = 0;
        // SAFETY: a null buffer asks for the size; the second call writes
        // at most `size` bytes into a buffer of that size.
        unsafe {
            let status = RegGetValueW(
                self.0,
                std::ptr::null(),
                name.as_ptr(),
                flags,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut size,
            );
            if status == ERROR_FILE_NOT_FOUND {
                return Ok(None);
            }
            check(status, "read registry value")?;
            ensure!(size <= limit, "registry value is too large");
            let mut data = vec![0u8; size as usize];
            let status = RegGetValueW(
                self.0,
                std::ptr::null(),
                name.as_ptr(),
                flags,
                std::ptr::null_mut(),
                data.as_mut_ptr().cast(),
                &mut size,
            );
            check(status, "read registry value")?;
            data.truncate(size as usize);
            Ok(Some(data))
        }
    }

    fn flush(&self) -> Result<()> {
        // SAFETY: the key is open.
        check(unsafe { RegFlushKey(self.0) }, "flush registry key")
    }
}

fn utf16_bytes(value: &[u16]) -> Vec<u8> {
    value.iter().flat_map(|unit| unit.to_le_bytes()).collect()
}

/// Registers the service name as an Application event log source.
pub fn register_event_source(name: &str, message_file: &str) -> Result<()> {
    let key = Key::create(&format!("{EVENT_SOURCE_KEY}{name}"))?;
    key.set(
        "EventMessageFile",
        REG_EXPAND_SZ,
        &utf16_bytes(&wide(message_file)),
    )?;
    // Error, warning and information.
    key.set_dword("TypesSupported", 7)
}

pub fn unregister_event_source(name: &str) -> Result<()> {
    let path = wide(&format!("{EVENT_SOURCE_KEY}{name}"));
    // SAFETY: `path` is terminated; the source key has no subkeys.
    let status = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, path.as_ptr()) };
    if status != ERROR_FILE_NOT_FOUND {
        check(status, "remove the event log source")?;
    }
    Ok(())
}

pub fn load_journal() -> Result<Option<Journal>> {
    let Some(key) = Key::open(SERVICE_KEY, KEY_QUERY_VALUE)? else {
        return Ok(None);
    };
    let Some(data) = key.get(RECOVERY_VALUE, RRF_RT_REG_BINARY, MAX_JOURNAL_BYTES)? else {
        return Ok(None);
    };
    let journal: Journal = serde_json::from_slice(&data).context("unreadable recovery journal")?;
    journal.validate()?;
    Ok(Some(journal))
}

/// Durable before it returns, so a crash right after leaves a journal.
pub fn store_journal(journal: &Journal) -> Result<()> {
    journal.validate()?;
    let data = serde_json::to_vec(journal)?;
    ensure!(
        data.len() <= MAX_JOURNAL_BYTES as usize,
        "recovery journal is too large"
    );
    let key = Key::create(SERVICE_KEY)?;
    key.set(RECOVERY_VALUE, REG_BINARY, &data)?;
    key.flush()
}

pub fn clear_journal() -> Result<()> {
    let Some(key) = Key::open(SERVICE_KEY, KEY_SET_VALUE)? else {
        return Ok(());
    };
    let name = wide(RECOVERY_VALUE);
    // SAFETY: `name` is terminated.
    let status = unsafe { RegDeleteValueW(key.0, name.as_ptr()) };
    if status != ERROR_FILE_NOT_FOUND {
        check(status, "delete recovery journal")?;
    }
    key.flush()
}

fn group_policy_rules() -> Result<bool> {
    let Some(key) = Key::open(GROUP_POLICY_RULES, KEY_READ)? else {
        return Ok(false);
    };
    let mut subkeys = 0;
    // SAFETY: only the subkey count is requested.
    let status = unsafe {
        RegQueryInfoKeyW(
            key.0,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null(),
            &mut subkeys,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    check(status, "read Group Policy name resolution rules")?;
    Ok(subkeys != 0)
}

/// Installs the catch-all rule; `false` when Group Policy rules exist, as
/// the DNS client then ignores local rules.
pub fn set_resolver_policy() -> Result<bool> {
    if group_policy_rules()? {
        return Ok(false);
    }
    let key = Key::create(RULE_KEY)?;
    key.set_dword("Version", RULE_VERSION)?;
    key.set("Name", REG_MULTI_SZ, &utf16_bytes(&RULE_NAME))?;
    key.set_string("GenericDNSServers", DNS_SERVER)?;
    key.set_dword("ConfigOptions", OVERRIDE_DNS)?;
    key.set_string("IPSECCARestriction", "")?;
    key.flush()?;
    flush_resolver_cache();
    Ok(true)
}

pub fn resolver_policy_present() -> Result<bool> {
    let Some(key) = Key::open(RULE_KEY, KEY_QUERY_VALUE)? else {
        return Ok(false);
    };
    // Each value decides what the rule matches or overrides.
    let dword = |value: u32| Some(value.to_le_bytes().to_vec());
    Ok(
        key.get("Version", RRF_RT_REG_DWORD, 4)? == dword(RULE_VERSION)
            && key.get("Name", RRF_RT_REG_MULTI_SZ, 1024)? == Some(utf16_bytes(&RULE_NAME))
            && key.get("ConfigOptions", RRF_RT_REG_DWORD, 4)? == dword(OVERRIDE_DNS)
            && key.get("GenericDNSServers", RRF_RT_REG_SZ, 1024)?
                == Some(utf16_bytes(&wide(DNS_SERVER))),
    )
}

pub fn clear_resolver_policy() -> Result<()> {
    let path = wide(RULE_KEY);
    // SAFETY: `path` is terminated; the rule key has no subkeys.
    let status = unsafe { RegDeleteKeyW(HKEY_LOCAL_MACHINE, path.as_ptr()) };
    if status != ERROR_FILE_NOT_FOUND {
        check(status, "delete the name resolution rule")?;
    }
    flush_resolver_cache();
    Ok(())
}

/// Drops answers cached before the rule changed. The export is present on
/// every supported Windows but not in the SDK headers, so it is resolved at
/// run time and its absence is not an error.
fn flush_resolver_cache() {
    let name = wide("dnsapi.dll");
    // SAFETY: System32 only; the module stays loaded, and the export takes
    // no arguments and returns a BOOL.
    unsafe {
        let module = LoadLibraryExW(
            name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            return;
        }
        if let Some(function) = GetProcAddress(module, c"DnsFlushResolverCache".as_ptr().cast()) {
            let flush: unsafe extern "system" fn() -> i32 = std::mem::transmute(function);
            flush();
        }
    }
}
