//! The Android system resolver for wire queries.
//!
//! Android apps cannot read the resolver configuration (there is no
//! `/etc/resolv.conf`), so the host reports the network beneath its VPN:
//! its handle, its DNS servers and whether Private DNS is in use. From
//! Android 10 a query goes to the system resolver on that network through
//! `android_res_nsend`, which keeps Private DNS. Before that the core asks
//! the network's servers directly over plain DNS, which is refused while
//! Private DNS is on: a plaintext query would bypass it.

use anyhow::{Result, bail, ensure};
use std::net::{IpAddr, SocketAddr};
use std::sync::Mutex;

/// The network beneath the VPN, as the host reports it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AndroidSystemNetwork {
    /// The network's `net_handle_t`, from `Network.getNetworkHandle()`.
    pub handle: u64,
    /// The DNS servers the network's link properties list.
    pub servers: Vec<IpAddr>,
    /// Private DNS is in use on the network.
    pub private_dns: bool,
}

#[derive(Default)]
struct State {
    generation: u64,
    network: Option<AndroidSystemNetwork>,
}

static STATE: Mutex<State> = Mutex::new(State {
    generation: 0,
    network: None,
});

/// Records the network the host reports, or that it has none. A different
/// network makes the answers to queries still in flight stale.
pub fn set_android_system_network(network: Option<AndroidSystemNetwork>) {
    let mut state = STATE.lock().unwrap_or_else(|error| error.into_inner());
    if state.network != network {
        state.generation = state.generation.wrapping_add(1);
        state.network = network;
    }
}

/// Where a system query goes, and the network it was meant for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    /// The system resolver on the network (Android 10 and later); handle 0
    /// asks the process's default network.
    System { handle: u64, generation: u64 },
    /// The network's own servers over plain DNS.
    Servers {
        servers: Vec<SocketAddr>,
        generation: u64,
    },
}

impl Route {
    fn generation(&self) -> u64 {
        match self {
            Route::System { generation, .. } | Route::Servers { generation, .. } => *generation,
        }
    }

    /// Fails when the network changed after the query started, so its
    /// answer, meant for the old network, is dropped.
    pub(crate) fn ensure_current(&self) -> Result<()> {
        let state = STATE.lock().unwrap_or_else(|error| error.into_inner());
        ensure!(
            state.generation == self.generation(),
            "the network changed during the system DNS query"
        );
        Ok(())
    }
}

/// The route a system query takes now.
#[cfg(target_os = "android")]
pub(crate) fn route() -> Result<Route> {
    route_with(native::available())
}

fn route_with(native: bool) -> Result<Route> {
    let state = STATE.lock().unwrap_or_else(|error| error.into_inner());
    let generation = state.generation;
    if native {
        let handle = state.network.as_ref().map_or(0, |network| network.handle);
        return Ok(Route::System { handle, generation });
    }
    Ok(Route::Servers {
        servers: plain_servers_in(&state)?,
        generation,
    })
}

/// The network's servers for plain queries, refused while Private DNS is on.
pub(crate) fn plain_servers() -> Result<Vec<SocketAddr>> {
    let state = STATE.lock().unwrap_or_else(|error| error.into_inner());
    plain_servers_in(&state)
}

fn plain_servers_in(state: &State) -> Result<Vec<SocketAddr>> {
    let Some(network) = &state.network else {
        bail!("the app has not reported the network's DNS servers");
    };
    ensure!(
        !network.private_dns,
        "Private DNS is on, and a plain DNS query would bypass it; Android 10 or later queries the system resolver instead"
    );
    let mut servers = Vec::new();
    for address in &network.servers {
        let server = SocketAddr::new(*address, 53);
        if !servers.contains(&server) {
            servers.push(server);
        }
    }
    ensure!(!servers.is_empty(), "the network lists no DNS server");
    Ok(servers)
}

/// Sends `query` to the system resolver on `handle` and waits up to
/// `timeout` for its answer. `fresh` skips the resolver's cache, as a delay
/// measurement needs.
#[cfg(target_os = "android")]
pub(crate) fn send(
    handle: u64,
    query: &[u8],
    fresh: bool,
    timeout: std::time::Duration,
) -> Result<Vec<u8>> {
    native::send(handle, query, fresh, timeout)
}

#[cfg(target_os = "android")]
mod native {
    //! `android_res_nsend` and its companions arrived in API 29, after the
    //! app's minimum, so they are looked up when first needed.

    use super::super::MAX_DNS_MESSAGE_SIZE;
    use anyhow::{Context as _, Result, bail};
    use std::ffi::{c_int, c_void};
    use std::io;
    use std::sync::OnceLock;
    use std::time::{Duration, Instant};

    const NO_CACHE_LOOKUP: u32 = 1 << 2;

    type Nsend = unsafe extern "C" fn(u64, *const u8, usize, u32) -> c_int;
    type Nresult = unsafe extern "C" fn(c_int, *mut c_int, *mut u8, usize) -> c_int;
    type Cancel = unsafe extern "C" fn(c_int);

    struct Api {
        nsend: Nsend,
        nresult: Nresult,
        cancel: Cancel,
    }

    fn api() -> Option<&'static Api> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(|| {
            // SAFETY: the library name is a NUL-terminated literal, and
            // libandroid stays loaded for the life of the process.
            let library = unsafe { libc::dlopen(c"libandroid.so".as_ptr(), libc::RTLD_NOW) };
            if library.is_null() {
                return None;
            }
            let symbol = |name: &std::ffi::CStr| {
                // SAFETY: `library` is a live handle and `name` is NUL-terminated.
                let address = unsafe { libc::dlsym(library, name.as_ptr()) };
                (!address.is_null()).then_some(address)
            };
            let nsend = symbol(c"android_res_nsend")?;
            let nresult = symbol(c"android_res_nresult")?;
            let cancel = symbol(c"android_res_cancel")?;
            // SAFETY: the NDK declares these functions with exactly these
            // signatures (android/multinetwork.h).
            unsafe {
                Some(Api {
                    nsend: std::mem::transmute::<*mut c_void, Nsend>(nsend),
                    nresult: std::mem::transmute::<*mut c_void, Nresult>(nresult),
                    cancel: std::mem::transmute::<*mut c_void, Cancel>(cancel),
                })
            }
        })
        .as_ref()
    }

    pub(super) fn available() -> bool {
        api().is_some()
    }

    pub(super) fn send(
        handle: u64,
        query: &[u8],
        fresh: bool,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let Some(api) = api() else {
            bail!("the system resolver needs Android 10 or later");
        };
        let flags = if fresh { NO_CACHE_LOOKUP } else { 0 };
        // SAFETY: the query buffer outlives the call, which copies it.
        let fd = unsafe { (api.nsend)(handle, query.as_ptr(), query.len(), flags) };
        if fd < 0 {
            return Err(io::Error::from_raw_os_error(-fd))
                .context("system resolver refused the query");
        }
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let mut poll = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            let millis = c_int::try_from(left.as_millis()).unwrap_or(c_int::MAX);
            // SAFETY: `poll` is one live pollfd for the duration of the call.
            let ready = unsafe { libc::poll(&mut poll, 1, millis) };
            if ready > 0 {
                break;
            }
            let error = io::Error::last_os_error();
            if ready < 0 && error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            // SAFETY: `fd` came from nsend and has not been consumed;
            // cancelling closes it.
            unsafe { (api.cancel)(fd) };
            if ready == 0 {
                bail!("system resolver query timed out");
            }
            return Err(error).context("wait for the system resolver");
        }
        let mut rcode: c_int = 0;
        let mut answer = vec![0_u8; MAX_DNS_MESSAGE_SIZE];
        // SAFETY: `fd` is ready and consumed (closed) here; the buffer
        // length is passed exactly as allocated.
        let length = unsafe { (api.nresult)(fd, &mut rcode, answer.as_mut_ptr(), answer.len()) };
        if length < 0 {
            return Err(io::Error::from_raw_os_error(-length))
                .context("system resolver query failed");
        }
        answer.truncate(usize::try_from(length).context("invalid system DNS answer length")?);
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // One test owns the process-wide state, so the steps run in order.
    #[test]
    fn a_query_follows_the_network_the_app_reports() {
        set_android_system_network(None);
        let unreported = route_with(false).unwrap_err().to_string();
        assert!(unreported.contains("has not reported"), "{unreported}");
        assert!(matches!(
            route_with(true).unwrap(),
            Route::System { handle: 0, .. }
        ));

        let network = AndroidSystemNetwork {
            handle: 4_294_967_309,
            servers: vec![
                "192.0.2.53".parse().unwrap(),
                "2001:db8::53".parse().unwrap(),
                "192.0.2.53".parse().unwrap(),
            ],
            private_dns: false,
        };
        set_android_system_network(Some(network.clone()));
        let Route::Servers { servers, .. } = route_with(false).unwrap() else {
            panic!("plain servers expected");
        };
        assert_eq!(
            servers,
            vec![
                "192.0.2.53:53".parse::<SocketAddr>().unwrap(),
                "[2001:db8::53]:53".parse().unwrap(),
            ]
        );
        let started = route_with(true).unwrap();
        assert!(matches!(
            started,
            Route::System {
                handle: 4_294_967_309,
                ..
            }
        ));
        set_android_system_network(Some(network.clone()));
        started.ensure_current().unwrap();

        set_android_system_network(Some(AndroidSystemNetwork {
            private_dns: true,
            ..network
        }));
        let stale = started.ensure_current().unwrap_err().to_string();
        assert!(stale.contains("network changed"), "{stale}");
        let private = plain_servers().unwrap_err().to_string();
        assert!(private.contains("Private DNS"), "{private}");
        assert!(route_with(false).is_err());
        assert!(route_with(true).is_ok());

        set_android_system_network(Some(AndroidSystemNetwork::default()));
        let empty = plain_servers().unwrap_err().to_string();
        assert!(empty.contains("no DNS server"), "{empty}");
        set_android_system_network(None);
    }
}
