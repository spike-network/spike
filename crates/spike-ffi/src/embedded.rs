//! Safe Rust embedding API for hosts written in Rust.
//!
//! Requests, responses and events use exactly the same JSON as the C ABI:
//! every call returns the `{ok, result, error, code?, args?}` envelope as a string, so a
//! host can share its decoding with hosts that use the C functions.
//! [`EmbeddedRuntime::request_value`] is the direct variant for Rust hosts:
//! it returns the result value without building the envelope string.
//! The `policies` request returns the same runtime leaf policy catalog as
//! HTTP `GET /policies`, including unreferenced proxies and built-in policies.
//! Combine it with `groups` when presenting a Global target selector.
//!
//! All methods block the calling thread. Call them from a dedicated thread,
//! never from a UI thread or from inside another async runtime.
//!
//! [`EmbeddedRuntime`] is `Send + Sync`: requests may run concurrently from
//! several threads. Events have a single cursor, so keep one reader thread.
//! A lagged reader receives an error envelope and should reload a full
//! snapshot before reading further events. Shutdown calls are idempotent.
//! Once the runtime stops, requests and readiness return error envelopes;
//! the event reader drains buffered events and then gets a closed-stream
//! error. [`EmbeddedRuntime::wait_stopped`] bounds how long a host waits for
//! a graceful stop before forcing one.

use super::{
    EmbeddedConfig, ErrorParts, RuntimeRequest, SpikeRuntime, envelope, error_parts, prepare_tun,
};
use anyhow::{Context, Result};
#[cfg(any(target_os = "macos", windows))]
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Duration;

/// A failed request, carrying the same message, optional machine-readable
/// code and code arguments as the `error`, `code` and `args` fields of the
/// JSON envelope. Codes and their arguments are listed in
/// `docs/reference/error-codes.md`; `message` is English and meant for logs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestError {
    pub message: String,
    pub code: Option<&'static str>,
    pub args: BTreeMap<String, String>,
}

impl RequestError {
    /// The code and arguments of any error returned by this crate, including
    /// [`EmbeddedRuntime::create`] startup failures.
    pub fn from_error(error: &anyhow::Error) -> Self {
        let ErrorParts {
            message,
            code,
            args,
        } = error_parts(error);
        let code = code.and_then(|code| spike_core::runtime::user_error::codes::find(&code));
        Self {
            message,
            code: code.map(|entry| entry.code),
            args,
        }
    }
}

impl std::fmt::Display for RequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for RequestError {}

/// A runtime hosted in this process. Dropping it forces shutdown and waits
/// for the runtime thread to exit.
pub struct EmbeddedRuntime {
    runtime: SpikeRuntime,
}

impl EmbeddedRuntime {
    /// Starts a runtime from the embedded configuration JSON accepted by
    /// `spike_runtime_create`. Startup continues in the background; call
    /// [`EmbeddedRuntime::wait_ready`] before sending requests.
    pub fn create(config_json: &str) -> Result<Self> {
        let config: EmbeddedConfig =
            serde_json::from_str(config_json).context("parse engine configuration")?;
        Ok(Self {
            runtime: SpikeRuntime::start(config)?,
        })
    }

    /// Starts a runtime that captures the packets of the interface an
    /// Android `VpnService.Builder` established. `config_json` must enable
    /// `tun` without `tun_auto_route`, and its TUN address and MTU must match
    /// the ones the service configured. The runtime owns `descriptor` from
    /// here on, also when startup fails. The host keeps its own sockets off
    /// the interface (for example by excluding its package from the VPN).
    #[cfg(target_os = "android")]
    pub fn create_with_vpn_service(
        config_json: &str,
        descriptor: std::os::fd::OwnedFd,
    ) -> Result<Self> {
        let config: EmbeddedConfig =
            serde_json::from_str(config_json).context("parse engine configuration")?;
        Ok(Self {
            runtime: SpikeRuntime::start_with_tun(config, Some(descriptor))?,
        })
    }

    /// Waits for startup and returns the readiness envelope. With a timeout,
    /// an error envelope is returned once it elapses.
    pub fn wait_ready(&self, timeout: Option<Duration>) -> String {
        envelope(self.runtime.wait_ready(timeout))
    }

    /// Runs one runtime request, as `spike_runtime_request`.
    pub fn request_json(&self, request_json: &str) -> String {
        envelope(
            serde_json::from_str(request_json)
                .context("parse runtime request")
                .and_then(|request| self.runtime.request(request)),
        )
    }

    /// Runs one runtime request with the same semantics as
    /// [`EmbeddedRuntime::request_json`], but returns the result value or
    /// error directly, without the envelope serialisation round trip.
    /// Blocks the calling thread.
    pub fn request_value(&self, request_json: &str) -> Result<serde_json::Value, RequestError> {
        serde_json::from_str(request_json)
            .context("parse runtime request")
            .and_then(|request| self.runtime.request(request))
            .map_err(|error| RequestError::from_error(&error))
    }

    /// Runs one typed request, dispatching it without a JSON round trip.
    /// Semantics match [`EmbeddedRuntime::request_value`]. Blocks the
    /// calling thread.
    pub fn request(&self, request: RuntimeRequest) -> Result<serde_json::Value, RequestError> {
        self.runtime
            .request(request)
            .map_err(|error| RequestError::from_error(&error))
    }

    /// Waits up to `timeout` for the next event, as `spike_runtime_next_event`.
    /// A timeout yields a successful envelope with a `null` result. Only one
    /// thread may read events at a time.
    pub fn next_event_json(&self, timeout: Duration) -> String {
        envelope(self.runtime.next_event(timeout))
    }

    /// Waits up to `timeout` for the next list-change announcement, as
    /// `GET /spike/refresh/stream` delivers it: `{"connections": revision,
    /// "http_capture": revision}`, or a `null` result on timeout. Only one
    /// thread may wait at a time.
    pub fn next_refresh_json(&self, timeout: Duration) -> String {
        envelope(self.runtime.next_refresh(timeout))
    }

    /// Requests a graceful shutdown without waiting for it.
    pub fn shutdown(&self) {
        self.runtime.request_shutdown();
    }

    /// Stops the runtime immediately without waiting for it.
    pub fn force_shutdown(&self) {
        self.runtime.request_force_shutdown();
    }

    /// Waits up to `timeout` for the runtime thread to exit and returns
    /// whether it has. Does not request a shutdown itself; once it returns
    /// `true`, dropping the runtime no longer blocks.
    pub fn wait_stopped(&self, timeout: Duration) -> bool {
        self.runtime.wait_stopped(timeout)
    }

    /// Hands the application end of the adapter owner's packet pipe to the
    /// runtime, which takes ownership of the handle on success and failure.
    /// `plan_json` is the plan [`prepare_tun_json`] returned and the adapter
    /// owner applied. The runtime must have started without a TUN.
    #[cfg(windows)]
    pub fn attach_packet_pipe(
        &self,
        plan_json: &str,
        pipe: std::os::windows::io::OwnedHandle,
    ) -> String {
        envelope((|| {
            spike_core::runtime::panic_guard::ensure_healthy()?;
            let plan = serde_json::from_str(plan_json).context("parse managed TUN plan")?;
            self.runtime.attach_packet_pipe(pipe, plan)?;
            Ok(json!({ "attached": true }))
        })())
    }

    /// Detaches a managed TUN without stopping the explicit proxy listeners,
    /// as `spike_runtime_detach_helper_tun`. Detaching nothing succeeds.
    #[cfg(any(target_os = "macos", windows))]
    pub fn detach_tun(&self) -> String {
        envelope((|| {
            spike_core::runtime::panic_guard::ensure_healthy()?;
            self.runtime.detach_managed_tun()?;
            Ok(json!({ "attached": false }))
        })())
    }
}

/// Compiles the TUN plan for an embedded configuration without changing
/// interfaces, DNS or routes, as `spike_tun_prepare`. The host's privileged
/// adapter owner applies the plan before the runtime attaches its packets.
pub fn prepare_tun_json(config_json: &str) -> String {
    envelope(
        spike_core::runtime::panic_guard::ensure_healthy().and_then(|()| prepare_tun(config_json)),
    )
}

/// Offline profile editing codec, as `spike_profile_editor_request`. Reads
/// local sources only; never writes files or starts a runtime.
pub fn profile_editor_request_json(request_json: &str) -> String {
    envelope(
        spike_core::runtime::panic_guard::ensure_healthy()
            .and_then(|()| spike_editor::offline::request(request_json)),
    )
}

pub use spike_core::runtime::{FlowOwner, FlowOwnerLookup, FlowOwnerQuery};

/// Installs or clears (`None`) the lookup an Android host uses to tell the
/// runtime which app owns a flow, for `PROCESS-NAME` rules, the
/// connections' process and metered network mode's allowlist. The lookup
/// runs on the runtime's blocking threads, a batch of flows at a time.
pub fn set_flow_owner_lookup(lookup: Option<FlowOwnerLookup>) {
    spike_core::runtime::set_flow_owner_lookup(lookup);
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};
    use std::net::{Ipv4Addr, TcpListener, UdpSocket};

    fn reserve_port() -> u16 {
        TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    fn parse(envelope: &str) -> Value {
        serde_json::from_str(envelope).unwrap()
    }

    #[test]
    fn request_error_matches_envelope_error_fields() {
        let makers: [fn() -> anyhow::Error; 3] = [
            || anyhow::anyhow!("mock failure"),
            || anyhow::Error::new(spike_core::runtime::NetworkUnavailable),
            || {
                use spike_core::runtime::user_error::{UserError, codes};
                anyhow::Error::new(
                    UserError::new(&codes::PROFILE_GROUP_MEMBER_UNAVAILABLE)
                        .arg("group", "Group-A")
                        .arg("member", "Missing-B"),
                )
                .context("validate group policy references")
            },
        ];
        for make in makers {
            let envelope = parse(&envelope(Err(make())));
            let request_error = RequestError::from_error(&make());
            assert_eq!(envelope["error"], request_error.message);
            assert_eq!(envelope["code"].as_str(), request_error.code);
            assert_eq!(
                envelope.get("args").cloned().unwrap_or_else(|| json!({})),
                json!(request_error.args)
            );
        }
    }

    #[test]
    fn invalid_engine_configuration_uses_engine_terminology() {
        let error = match EmbeddedRuntime::create("{") {
            Ok(_) => panic!("invalid engine configuration was accepted"),
            Err(error) => error,
        };
        assert_eq!(error.to_string(), "parse engine configuration");
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn dashboard_polls_reuse_loopback_connections_and_recheck_each_request() {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpStream;

        fn get(socket: &mut BufReader<TcpStream>, path: &str, headers: &str, status: u16) {
            write!(
                socket.get_mut(),
                "GET {path} HTTP/1.1\r\nHost: localhost\r\n{headers}\r\n\r\n"
            )
            .unwrap();
            let mut line = String::new();
            socket.read_line(&mut line).unwrap();
            assert!(line.starts_with(&format!("HTTP/1.1 {status} ")), "{line}");
            let mut length = None;
            loop {
                line.clear();
                assert_ne!(socket.read_line(&mut line).unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = Some(value.trim().parse::<usize>().unwrap());
                }
            }
            let mut body = vec![0; length.unwrap()];
            socket.read_exact(&mut body).unwrap();
        }

        let root = tempfile::tempdir().unwrap();
        let profile = root.path().join("profile.conf");
        std::fs::write(&profile, "[Rule]\nFINAL,DIRECT\n").unwrap();
        let port = reserve_port();
        let config = json!({
            "profile_path": profile,
            "disable_default_mixed_listener": true,
            "dashboard_api_port": port,
            "dashboard_api_token": "mock-secret",
            "cache_dir": root.path().join("cache"),
            "state_dir": root.path().join("state"),
            "runtime_dir": root.path().join("runtime"),
        });
        let runtime = EmbeddedRuntime::create(&config.to_string()).unwrap();
        let ready = parse(&runtime.wait_ready(Some(Duration::from_secs(10))));
        assert_eq!(ready["ok"], true, "{ready}");
        let connect = || {
            let socket = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            BufReader::new(socket)
        };
        let auth = "X-Key: mock-secret";
        let summary = "/spike/refresh/summary";
        let mut socket = connect();
        get(&mut socket, summary, auth, 200);
        get(&mut socket, "/spike/connections/changes", auth, 200);
        get(&mut socket, summary, "X-Key: mock-pass", 401);
        assert!(socket.fill_buf().unwrap().is_empty());

        let mut socket = connect();
        get(
            &mut socket,
            summary,
            &format!("{auth}\r\nConnection: close"),
            200,
        );
        assert!(socket.fill_buf().unwrap().is_empty());

        let mut socket = connect();
        get(&mut socket, summary, auth, 200);
        get(&mut socket, "/health", auth, 200);
        assert!(socket.fill_buf().unwrap().is_empty());

        let mut idle = connect();
        get(&mut idle, summary, auth, 200);
        runtime.shutdown();
        assert!(runtime.wait_stopped(Duration::from_secs(5)));
        assert!(idle.fill_buf().unwrap().is_empty());
    }

    #[test]
    fn rust_host_uses_the_c_abi_envelopes() {
        let root = std::env::temp_dir().join(format!(
            "spike-ffi-embedded-{}-{}",
            std::process::id(),
            reserve_port()
        ));
        std::fs::create_dir(&root).unwrap();
        let profile = root.join("profile.conf");
        std::fs::write(
            &profile,
            "[General]\nloglevel = error\n[Proxy]\nmock-proxy = http, 192.0.2.1, 443\n\
             [Proxy Group]\nmock-group = select, mock-proxy, policy-path=mock-provider.list, underlying-proxy=DIRECT\n[Rule]\nFINAL,DIRECT\n",
        )
        .unwrap();
        std::fs::write(
            root.join("mock-provider.list"),
            "mock-imported = socks5, proxy.example.test, 1080, mock-user, mock-pass\n",
        )
        .unwrap();
        let mixed_port = reserve_port();
        let config = json!({
            "profile_path": profile,
            "mixed_port": mixed_port,
            "dashboard_api_port": reserve_port(),
            "dashboard_api_token": "mock-secret",
            "cache_dir": root.join("cache"),
            "state_dir": root.join("state"),
            "runtime_dir": root.join("runtime"),
        });
        let runtime = EmbeddedRuntime::create(&config.to_string()).unwrap();
        assert_eq!(
            parse(&runtime.wait_ready(Some(Duration::from_secs(10))))["ok"],
            true
        );

        let status = parse(&runtime.request_json(r#"{"command":"status"}"#));
        assert_eq!(status["ok"], true);
        assert_eq!(status["result"]["rules"], 1);

        let policies = parse(&runtime.request_json(r#"{"command":"policies"}"#));
        assert_eq!(policies["ok"], true);
        let names: Vec<_> = policies["result"]["policies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|policy| policy["name"].as_str().unwrap())
            .collect();
        for name in ["mock-proxy", "DIRECT", "REJECT"] {
            assert!(names.contains(&name), "missing policy: {name}");
        }

        let revision = status["result"]["revision"].as_u64().unwrap();
        let details = |name: &str, revision: u64, reveal_credential: bool| {
            parse(
                &runtime.request_json(
                    &json!({
                        "command": "policy_details", "name": name, "revision": revision,
                        "reveal_credential": reveal_credential,
                    })
                    .to_string(),
                ),
            )
        };
        let local = details("mock-proxy", revision, false);
        assert_eq!(local["result"]["host"], "192.0.2.1");
        let imported_name = "mock-imported (via DIRECT)";
        let hidden = details(imported_name, revision, false);
        assert_eq!(hidden["result"]["host"], "proxy.example.test");
        assert_eq!(hidden["result"]["port"], 1080);
        assert_eq!(hidden["result"]["username"], "mock-user");
        assert_eq!(hidden["result"]["underlying_proxy"], "DIRECT");
        assert_eq!(hidden["result"]["credential_kind"], "password");
        assert!(hidden["result"].get("credential").is_none());
        assert!(!policies.to_string().contains("mock-pass"));
        assert_eq!(
            details(imported_name, revision, true)["result"]["credential"],
            "mock-pass"
        );
        assert_eq!(details(imported_name, revision + 1, true)["ok"], false);
        assert_eq!(details("Mock-Imported", revision, true)["ok"], false);

        let cache = parse(&runtime.request_json(r#"{"command":"dns_cache"}"#));
        assert_eq!(cache["ok"], true);

        // Without an attached TUN, detaching is a successful no-op.
        #[cfg(any(target_os = "macos", windows))]
        assert_eq!(parse(&runtime.detach_tun())["result"]["attached"], false);
        assert_eq!(parse(&prepare_tun_json("{"))["ok"], false);
        assert!(cache["result"]["records"].is_array());
        assert!(cache["result"]["dnsCache"].is_array());

        let invalid = parse(&runtime.request_json(r#"{"command":"no_such_command"}"#));
        assert_eq!(invalid["ok"], false);
        assert!(
            invalid["error"]
                .as_str()
                .unwrap()
                .contains("parse runtime request")
        );

        let idle = parse(&runtime.next_event_json(Duration::from_millis(1)));
        assert_eq!(idle["ok"], true);

        // A proxied connection is announced on the refresh channel.
        let idle = parse(&runtime.next_refresh_json(Duration::from_millis(1)));
        assert_eq!(idle, json!({"ok": true, "result": null}));
        let idle = parse(&runtime.request_json(r#"{"command":"wait_refresh","timeout_ms":1}"#));
        assert_eq!(idle, json!({"ok": true, "result": null}));
        let mut client = std::net::TcpStream::connect((Ipv4Addr::LOCALHOST, mixed_port)).unwrap();
        std::io::Write::write_all(
            &mut client,
            b"CONNECT 127.0.0.1:19999 HTTP/1.1\r\nHost: 127.0.0.1:19999\r\n\r\n",
        )
        .unwrap();
        let announced = (0..50)
            .map(|_| parse(&runtime.next_refresh_json(Duration::from_millis(100))))
            .find(|refresh| refresh["result"]["connections"].as_u64().unwrap_or(0) > 0)
            .expect("connection change is announced");
        assert_eq!(announced["ok"], true);
        assert!(announced["result"]["http_capture"].is_u64());
        // A host that saw older revisions is answered at once.
        let behind = parse(&runtime.request_json(
            r#"{"command":"wait_refresh","after":{"connections":0,"http_capture":0},"timeout_ms":60000}"#,
        ));
        assert!(
            behind["result"]["connections"].as_u64().unwrap() > 0,
            "{behind}"
        );
        drop(client);
        assert!(!runtime.wait_stopped(Duration::from_millis(1)));

        runtime.shutdown();
        runtime.shutdown();
        assert!(runtime.wait_stopped(Duration::from_secs(10)));
        assert!(runtime.wait_stopped(Duration::ZERO));
        for envelope in [
            runtime.request_json(r#"{"command":"status"}"#),
            runtime.wait_ready(Some(Duration::from_millis(10))),
            runtime.wait_ready(None),
        ] {
            assert_eq!(parse(&envelope)["ok"], false, "{envelope}");
        }
        let closed = (0..1024)
            .map(|_| parse(&runtime.next_event_json(Duration::from_millis(10))))
            .find(|event| event["ok"] == false)
            .expect("event stream closes after shutdown");
        assert!(closed["error"].as_str().unwrap().contains("closed"));

        drop(runtime);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn shutdown_releases_requests_still_in_flight() {
        let root = std::env::temp_dir().join(format!(
            "spike-ffi-embedded-stop-{}-{}",
            std::process::id(),
            reserve_port()
        ));
        std::fs::create_dir(&root).unwrap();
        // A resolver that reads queries and never answers them.
        let resolver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        resolver
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let profile = root.join("profile.conf");
        std::fs::write(
            &profile,
            format!(
                "[General]\nloglevel = error\ndns-server = {}\n[Rule]\nFINAL,DIRECT\n",
                resolver.local_addr().unwrap()
            ),
        )
        .unwrap();
        let config = json!({
            "profile_path": profile,
            "mixed_port": reserve_port(),
            "cache_dir": root.join("cache"),
            "state_dir": root.join("state"),
            "runtime_dir": root.join("runtime"),
        });
        let runtime = std::sync::Arc::new(EmbeddedRuntime::create(&config.to_string()).unwrap());
        assert_eq!(
            parse(&runtime.wait_ready(Some(Duration::from_secs(10))))["ok"],
            true
        );

        let caller = runtime.clone();
        let (answered, answer) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            answered
                .send(caller.request_json(
                    r#"{"command":"query_dns","name":"slow.example.test","qtype":"A"}"#,
                ))
                .unwrap();
        });
        resolver.recv_from(&mut [0; 512]).unwrap();
        runtime.shutdown();
        // The resolver never replies, so only shutdown can answer the query.
        let envelope = parse(
            &answer
                .recv_timeout(Duration::from_secs(2))
                .expect("shutdown left the pending query unanswered"),
        );
        assert_eq!(envelope["ok"], false, "{envelope}");
        assert!(envelope["error"].as_str().unwrap().contains("stopping"));
        assert!(runtime.wait_stopped(Duration::from_secs(10)));

        drop(runtime);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn runtime_can_be_shared_with_worker_threads() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<EmbeddedRuntime>();
    }

    #[test]
    fn rust_host_reports_invalid_configuration_and_editor_errors() {
        assert!(EmbeddedRuntime::create("{").is_err());
        let editor = parse(&profile_editor_request_json("{"));
        assert_eq!(editor["ok"], false);
        assert!(editor["error"].is_string());
    }
}
