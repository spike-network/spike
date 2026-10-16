//! Windows network path notifications from IP Helper.
//!
//! Route, unicast address and interface notifications only wake the
//! listener; the default path fingerprint decides whether anything the
//! runtime depends on actually changed.

use super::{NetworkPathFingerprint, confirm_path_fingerprint_change, initial_path_fingerprint};
use crate::runtime::control::ControlPlane;
use anyhow::Context as _;
use std::collections::{BTreeSet, HashSet};
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::time::{Duration, Instant, timeout_at};
use windows_sys::Win32::Foundation::{HANDLE, NO_ERROR, WIN32_ERROR};
use windows_sys::Win32::NetworkManagement::IpHelper::{
    CancelMibChangeNotify2, MIB_IPFORWARD_ROW2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
    MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
    NotifyUnicastIpAddressChange,
};
use windows_sys::Win32::Networking::WinSock::AF_UNSPEC;

const DEBOUNCE: Duration = Duration::from_secs(3);
const SOURCE: &str = "ip-helper";

pub(super) async fn run(plane: Arc<ControlPlane>) -> anyhow::Result<()> {
    let (sender, mut receiver) = mpsc::channel(1);
    let _subscriptions = Subscriptions::register(sender)?;
    let mut fingerprint = initial_path_fingerprint(SOURCE);
    while receiver.recv().await.is_some() {
        let deadline = Instant::now() + DEBOUNCE;
        while let Ok(Some(())) = timeout_at(deadline, receiver.recv()).await {}
        if !confirm_path_fingerprint_change(&mut fingerprint, SOURCE) {
            continue;
        }
        crate::runtime::network::invalidate();
        plane.handle_network_change(SOURCE).await;
    }
    anyhow::bail!("Windows network notifications stopped")
}

pub(super) fn current_path_fingerprint() -> std::io::Result<NetworkPathFingerprint> {
    let routes = crate::runtime::network::windows::default_routes();
    let aliases = routes
        .iter()
        .map(|(_, alias, _)| alias.as_str())
        .collect::<BTreeSet<_>>();
    let route_records = routes
        .iter()
        .map(|(metric, alias, gateway)| format!("{metric}\0{alias}\0{gateway}").into_bytes())
        .collect();
    let mut interfaces = HashSet::new();
    let mut address_records = Vec::new();
    for interface in if_addrs::get_if_addrs()? {
        if !aliases.contains(interface.name.as_str()) {
            continue;
        }
        let index = interface.index.unwrap_or_default();
        interfaces.insert(index);
        let (address, prefix) = match &interface.addr {
            if_addrs::IfAddr::V4(address) => (address.ip.to_string(), address.prefixlen),
            if_addrs::IfAddr::V6(address) => (address.ip.to_string(), address.prefixlen),
        };
        address_records.push(format!("{index}\0{address}/{prefix}").into_bytes());
    }
    Ok(NetworkPathFingerprint::from_records(
        route_records,
        address_records,
        &interfaces,
    ))
}

/// IP Helper registrations sharing one boxed sender as their context.
struct Subscriptions {
    handles: Vec<HANDLE>,
    context: *mut mpsc::Sender<()>,
}

// SAFETY: the handles and the context pointer are only used to cancel the
// registrations and free the sender, which may happen on any thread.
unsafe impl Send for Subscriptions {}

impl Subscriptions {
    fn register(sender: mpsc::Sender<()>) -> anyhow::Result<Self> {
        let mut subscriptions = Self {
            handles: Vec::new(),
            context: Box::into_raw(Box::new(sender)),
        };
        let context = subscriptions.context.cast_const().cast();
        let mut handle = std::ptr::null_mut();
        // SAFETY: the context outlives every registration because `Drop`
        // cancels them all before freeing it; on failure, the ones already
        // registered are cancelled the same way.
        unsafe {
            check(
                NotifyRouteChange2(AF_UNSPEC, Some(route_changed), context, false, &mut handle),
                "route",
            )?;
            subscriptions.handles.push(handle);
            check(
                NotifyUnicastIpAddressChange(
                    AF_UNSPEC,
                    Some(address_changed),
                    context,
                    false,
                    &mut handle,
                ),
                "unicast address",
            )?;
            subscriptions.handles.push(handle);
            check(
                NotifyIpInterfaceChange(
                    AF_UNSPEC,
                    Some(interface_changed),
                    context,
                    false,
                    &mut handle,
                ),
                "interface",
            )?;
            subscriptions.handles.push(handle);
        }
        Ok(subscriptions)
    }
}

impl Drop for Subscriptions {
    fn drop(&mut self) {
        for handle in self.handles.drain(..) {
            // SAFETY: each handle came from a successful registration.
            // Cancelling waits for callbacks already running, so none can
            // observe the sender after it is freed below.
            unsafe { CancelMibChangeNotify2(handle) };
        }
        // SAFETY: allocated by `Box::into_raw` in `register` and no longer
        // reachable from any registration.
        drop(unsafe { Box::from_raw(self.context) });
    }
}

fn check(status: WIN32_ERROR, kind: &str) -> anyhow::Result<()> {
    if status == NO_ERROR {
        return Ok(());
    }
    Err(std::io::Error::from_raw_os_error(status as i32))
        .with_context(|| format!("register Windows {kind} change notifications"))
}

/// A full channel already has a wake-up queued, which is all that matters.
unsafe fn wake(context: *const core::ffi::c_void) {
    // SAFETY: the context is the live sender owned by `Subscriptions`.
    let _ = unsafe { &*context.cast::<mpsc::Sender<()>>() }.try_send(());
}

unsafe extern "system" fn route_changed(
    context: *const core::ffi::c_void,
    row: *const MIB_IPFORWARD_ROW2,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: IP Helper passes either null or a row valid for this call.
    if let Some(row) = unsafe { row.as_ref() }
        && row.DestinationPrefix.PrefixLength != 0
    {
        return;
    }
    // SAFETY: see `wake`.
    unsafe { wake(context) };
}

unsafe extern "system" fn address_changed(
    context: *const core::ffi::c_void,
    _row: *const MIB_UNICASTIPADDRESS_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: see `wake`.
    unsafe { wake(context) };
}

unsafe extern "system" fn interface_changed(
    context: *const core::ffi::c_void,
    _row: *const MIB_IPINTERFACE_ROW,
    _kind: MIB_NOTIFICATION_TYPE,
) {
    // SAFETY: see `wake`.
    unsafe { wake(context) };
}
