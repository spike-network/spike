//! The Wintun driver library, loaded from the service's own directory or
//! System32 only, and one adapter with its packet session.

use super::{last_error, wide};
use crate::plan::ADAPTER_NAME;
use anyhow::{Result, bail};
use std::ffi::c_void;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::{HANDLE, HMODULE};
use windows_sys::Win32::NetworkManagement::Ndis::NET_LUID_LH;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_APPLICATION_DIR, LOAD_LIBRARY_SEARCH_SYSTEM32,
    LoadLibraryExW,
};
use windows_sys::core::GUID;

/// Fixed so Windows keeps one network profile for the adapter instead of a
/// new "Network N" per session.
const ADAPTER_GUID: GUID = GUID::from_u128(0x6152_5d3a_7c4e_4b8f_9a61_0b2c_7e5f_1d48);
const TUNNEL_TYPE: &str = "Spike";
/// Ring capacity in bytes; Wintun requires a power of two in 128 KiB–64 MiB.
const RING_CAPACITY: u32 = 0x40_0000;

type AdapterHandle = *mut c_void;
type SessionHandle = *mut c_void;

/// Declares the exports used and loads each by name with its documented
/// signature.
macro_rules! wintun_api {
    ($($vis:vis $name:ident: fn($($arg:ty),*) $(-> $ret:ty)?;)*) => {
        #[allow(non_snake_case)]
        pub(super) struct Api {
            $($vis $name: unsafe extern "system" fn($($arg),*) $(-> $ret)?,)*
        }

        impl Api {
            fn load(module: HMODULE) -> Result<Self> {
                Ok(Self {
                    $($name: {
                        let symbol = concat!("Wintun", stringify!($name), "\0");
                        // SAFETY: `symbol` is terminated.
                        let Some(function) = (unsafe { GetProcAddress(module, symbol.as_ptr()) }) else {
                            bail!("wintun.dll has no {} export", stringify!($name));
                        };
                        // SAFETY: the export has this signature in wintun.h.
                        unsafe {
                            std::mem::transmute::<
                                unsafe extern "system" fn() -> isize,
                                unsafe extern "system" fn($($arg),*) $(-> $ret)?,
                            >(function)
                        }
                    },)*
                })
            }
        }
    };
}

wintun_api! {
    CreateAdapter: fn(*const u16, *const u16, *const GUID) -> AdapterHandle;
    OpenAdapter: fn(*const u16) -> AdapterHandle;
    CloseAdapter: fn(AdapterHandle);
    GetAdapterLUID: fn(AdapterHandle, *mut NET_LUID_LH);
    StartSession: fn(AdapterHandle, u32) -> SessionHandle;
    EndSession: fn(SessionHandle);
    GetReadWaitEvent: fn(SessionHandle) -> HANDLE;
    pub(super) ReceivePacket: fn(SessionHandle, *mut u32) -> *mut u8;
    pub(super) ReleaseReceivePacket: fn(SessionHandle, *const u8);
    pub(super) AllocateSendPacket: fn(SessionHandle, u32) -> *mut u8;
    pub(super) SendPacket: fn(SessionHandle, *const u8);
}

/// The library stays loaded for the life of the process.
fn api() -> Result<&'static Api> {
    static API: OnceLock<Api> = OnceLock::new();
    if let Some(api) = API.get() {
        return Ok(api);
    }
    let name = wide("wintun.dll");
    // SAFETY: the search is limited to the service directory and System32,
    // never the current directory or PATH.
    let module = unsafe {
        LoadLibraryExW(
            name.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_APPLICATION_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        bail!(last_error("load wintun.dll"));
    }
    let api = Api::load(module)?;
    Ok(API.get_or_init(|| api))
}

/// A packet session shared by the bridge threads. Wintun allows one
/// receiver and one sender to use it concurrently.
pub(super) struct Session {
    pub(super) api: &'static Api,
    pub(super) handle: SessionHandle,
    pub(super) read_event: HANDLE,
}

// SAFETY: Wintun session handles may be used from any thread; the bridge
// keeps receiving on one thread and sending on another.
unsafe impl Send for Session {}
// SAFETY: as above.
unsafe impl Sync for Session {}

impl Drop for Session {
    fn drop(&mut self) {
        // SAFETY: the session is ended once, after both bridge threads exit.
        unsafe { (self.api.EndSession)(self.handle) };
    }
}

/// The adapter disappears, with every route and address on it, when its
/// handle closes, including when the service process dies.
pub struct Adapter {
    api: &'static Api,
    handle: AdapterHandle,
    luid: u64,
    /// Stopped first on drop, so the session ends before the adapter closes.
    pub(super) bridge: Option<super::bridge::Bridge>,
}

// SAFETY: the adapter handle is only used under the service's session lock.
unsafe impl Send for Adapter {}

impl Adapter {
    pub fn create() -> Result<Self> {
        let api = api()?;
        let name = wide(ADAPTER_NAME);
        let tunnel_type = wide(TUNNEL_TYPE);
        // SAFETY: the strings are terminated and outlive the calls; a
        // leftover adapter of the same name is closed, which removes it.
        let handle = unsafe {
            let stale = (api.OpenAdapter)(name.as_ptr());
            if !stale.is_null() {
                (api.CloseAdapter)(stale);
            }
            (api.CreateAdapter)(name.as_ptr(), tunnel_type.as_ptr(), &ADAPTER_GUID)
        };
        if handle.is_null() {
            bail!(last_error("create the Wintun adapter"));
        }
        let mut luid = NET_LUID_LH { Value: 0 };
        // SAFETY: `handle` is a live adapter.
        unsafe { (api.GetAdapterLUID)(handle, &mut luid) };
        // SAFETY: the union holds a plain 64-bit value.
        let luid = unsafe { luid.Value };
        Ok(Self {
            api,
            handle,
            luid,
            bridge: None,
        })
    }

    pub fn luid(&self) -> u64 {
        self.luid
    }

    pub(super) fn start_session(&self) -> Result<Session> {
        // SAFETY: `handle` is a live adapter; the capacity is in range.
        let handle = unsafe { (self.api.StartSession)(self.handle, RING_CAPACITY) };
        if handle.is_null() {
            bail!(last_error("start the Wintun session"));
        }
        // SAFETY: the event belongs to the live session and is not closed
        // by the caller.
        let read_event = unsafe { (self.api.GetReadWaitEvent)(handle) };
        Ok(Session {
            api: self.api,
            handle,
            read_event,
        })
    }
}

impl Drop for Adapter {
    fn drop(&mut self) {
        self.bridge = None;
        // SAFETY: the bridge and its session are gone; the adapter is closed
        // once.
        unsafe { (self.api.CloseAdapter)(self.handle) };
    }
}
