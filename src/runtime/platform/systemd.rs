//! Minimal systemd service-manager notifications without a runtime dependency.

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

    #[cfg(target_os = "linux")]
    fn send(&self, message: &str) -> io::Result<bool> {
        use std::os::linux::net::SocketAddrExt;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::net::{SocketAddr, UnixDatagram};
        use std::path::Path;

        let Some(address) = self.socket.as_deref() else {
            return Ok(false);
        };
        let socket = UnixDatagram::unbound()?;
        socket.set_nonblocking(true)?;
        let bytes = address.as_bytes();
        let written = if bytes.first() == Some(&b'@') {
            let address = SocketAddr::from_abstract_name(&bytes[1..])?;
            socket.send_to_addr(message.as_bytes(), &address)?
        } else {
            socket.send_to(message.as_bytes(), Path::new(address))?
        };
        if written != message.len() {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "systemd notification was truncated",
            ));
        }
        Ok(true)
    }

    #[cfg(not(target_os = "linux"))]
    fn send(&self, _message: &str) -> io::Result<bool> {
        let _ = &self.socket;
        Ok(false)
    }
}

#[cfg(all(test, target_os = "linux"))]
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
}
