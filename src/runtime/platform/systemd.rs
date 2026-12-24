//! Minimal service-manager notifications without a runtime dependency.
//!
//! Messages follow the systemd `sd_notify` datagram protocol. Any Unix
//! supervisor (or test harness) that binds a datagram socket and passes its
//! path in `NOTIFY_SOCKET` learns when the runtime starts serving and when it
//! begins shutting down; abstract `@` addresses exist only on Linux.

use std::ffi::OsString;
use std::io;

#[derive(Debug)]
pub(crate) struct SystemdNotifier {
    socket: Option<OsString>,
}

impl SystemdNotifier {
    pub(crate) fn from_env() -> Self {
        Self {
            socket: std::env::var_os("NOTIFY_SOCKET").filter(|value| !value.is_empty()),
        }
    }

    pub(crate) fn ready(&self) -> io::Result<bool> {
        self.send("READY=1\nSTATUS=Spike runtime is serving")
    }

    pub(crate) fn stopping(&self) -> io::Result<bool> {
        self.send("STOPPING=1\nSTATUS=Spike runtime is shutting down")
    }

    #[cfg(unix)]
    fn send(&self, message: &str) -> io::Result<bool> {
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::net::UnixDatagram;
        use std::path::Path;

        let Some(address) = self.socket.as_deref() else {
            return Ok(false);
        };
        let socket = UnixDatagram::unbound()?;
        socket.set_nonblocking(true)?;
        let written = match address.as_bytes().strip_prefix(b"@") {
            Some(name) => send_abstract(&socket, name, message)?,
            None => socket.send_to(message.as_bytes(), Path::new(address))?,
        };
        if written != message.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "systemd notification was truncated",
            ));
        }
        Ok(true)
    }

    #[cfg(not(unix))]
    fn send(&self, _message: &str) -> io::Result<bool> {
        let _ = &self.socket;
        Ok(false)
    }
}

#[cfg(target_os = "linux")]
fn send_abstract(
    socket: &std::os::unix::net::UnixDatagram,
    name: &[u8],
    message: &str,
) -> io::Result<usize> {
    use std::os::linux::net::SocketAddrExt;

    let address = std::os::unix::net::SocketAddr::from_abstract_name(name)?;
    socket.send_to_addr(message.as_bytes(), &address)
}

#[cfg(all(unix, not(target_os = "linux")))]
fn send_abstract(
    _socket: &std::os::unix::net::UnixDatagram,
    _name: &[u8],
    _message: &str,
) -> io::Result<usize> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "abstract notification sockets exist only on Linux",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::net::UnixDatagram;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    static NEXT_SOCKET: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn sends_ready_and_stopping_to_a_filesystem_socket() {
        let id = NEXT_SOCKET.fetch_add(1, Ordering::Relaxed);
        let path = std::path::PathBuf::from(format!(
            "/tmp/spike-notify-{}-{id}.sock",
            std::process::id()
        ));
        let listener = UnixDatagram::bind(&path).unwrap();
        listener
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let notifier = SystemdNotifier {
            socket: Some(path.clone().into_os_string()),
        };

        assert!(notifier.ready().unwrap());
        let mut buffer = [0_u8; 128];
        let size = listener.recv(&mut buffer).unwrap();
        assert_eq!(&buffer[..size], b"READY=1\nSTATUS=Spike runtime is serving");

        assert!(notifier.stopping().unwrap());
        let size = listener.recv(&mut buffer).unwrap();
        assert_eq!(
            &buffer[..size],
            b"STOPPING=1\nSTATUS=Spike runtime is shutting down"
        );
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn stays_silent_without_a_notification_socket() {
        let notifier = SystemdNotifier { socket: None };

        assert!(!notifier.ready().unwrap());
        assert!(!notifier.stopping().unwrap());
    }

    #[cfg(not(target_os = "linux"))]
    #[test]
    fn rejects_abstract_addresses_outside_linux() {
        let notifier = SystemdNotifier {
            socket: Some("@spike-notify".into()),
        };

        let error = notifier.ready().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
    }
}
