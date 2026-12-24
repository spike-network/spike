//! TCP retransmission sampling for smart-policy scoring.
//!
//! A smart dial may wrap its physical TCP socket in several protocol layers.
//! Rather than teaching every wrapper how to expose a file descriptor, the
//! centralized TCP connector records sockets in a task-local collector while
//! the dial is being built. Linux reads `TCP_INFO`, macOS reads
//! `TCP_CONNECTION_INFO`, and Windows reads `SIO_TCP_INFO`. Other platforms and
//! transports remain explicit and never synthesize packet-loss samples.

use std::future::Future;
use std::sync::{Arc, Mutex};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TcpRetransmissionSource {
    #[default]
    NotObserved,
    LinuxTcpInfo,
    MacosTcpConnectionInfo,
    WindowsTcpInfo,
    #[cfg_attr(
        any(target_os = "linux", target_os = "macos", windows),
        allow(dead_code)
    )]
    UnsupportedPlatform,
    #[cfg_attr(
        not(any(target_os = "linux", target_os = "macos", windows)),
        allow(dead_code)
    )]
    UnsupportedTransport,
    SamplingError,
}

impl TcpRetransmissionSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotObserved => "not-observed",
            Self::LinuxTcpInfo => "linux-tcp-info",
            Self::MacosTcpConnectionInfo => "macos-tcp-connection-info",
            Self::WindowsTcpInfo => "windows-tcp-info",
            Self::UnsupportedPlatform => "unsupported-platform",
            Self::UnsupportedTransport => "unsupported-transport",
            Self::SamplingError => "sampling-error",
        }
    }

    /// Whether this source carries counters read from a real socket.
    pub const fn is_native(self) -> bool {
        matches!(
            self,
            Self::LinuxTcpInfo | Self::MacosTcpConnectionInfo | Self::WindowsTcpInfo
        )
    }
}

/// The counter source of this build, if it can sample sockets.
const NATIVE_SOURCE: Option<TcpRetransmissionSource> = if cfg!(target_os = "linux") {
    Some(TcpRetransmissionSource::LinuxTcpInfo)
} else if cfg!(target_os = "macos") {
    Some(TcpRetransmissionSource::MacosTcpConnectionInfo)
} else if cfg!(windows) {
    Some(TcpRetransmissionSource::WindowsTcpInfo)
} else {
    None
};

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TcpRetransmissionSample {
    pub retransmitted_segments: u64,
    pub segments_out: u64,
    pub ratio: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TcpRetransmissionObservation {
    pub source: TcpRetransmissionSource,
    pub sample: Option<TcpRetransmissionSample>,
}

#[derive(Debug, Default)]
struct Collector {
    samplers: Vec<PlatformSampler>,
    capture_errors: u64,
}

tokio::task_local! {
    static TCP_RETRANSMISSION_COLLECTOR: Arc<Mutex<Collector>>;
}

/// Collect physical TCP sockets opened while `operation` builds one smart
/// outbound. Reused TCP sessions and non-TCP transports produce an explicit
/// unavailable source instead of a fabricated zero-loss sample.
pub async fn collect<F, T>(operation: F) -> (T, TcpRetransmissionTelemetry)
where
    F: Future<Output = T>,
{
    let collector = Arc::new(Mutex::new(Collector::default()));
    let result = TCP_RETRANSMISSION_COLLECTOR
        .scope(Arc::clone(&collector), operation)
        .await;
    let mut collector = collector
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let samplers = std::mem::take(&mut collector.samplers);
    let capture_errors = collector.capture_errors;
    drop(collector);
    (
        result,
        TcpRetransmissionTelemetry::new(samplers, capture_errors),
    )
}

/// Record a socket only when called inside a smart dial collector.
pub(crate) fn record_stream(stream: &TcpStream) {
    let _ = TCP_RETRANSMISSION_COLLECTOR.try_with(|collector| {
        let mut collector = collector
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        match PlatformSampler::new(stream) {
            Ok(Some(sampler)) => collector.samplers.push(sampler),
            Ok(None) => {}
            Err(error) => {
                collector.capture_errors = collector.capture_errors.saturating_add(1);
                tracing::debug!(%error, "failed to initialize TCP retransmission sampler");
            }
        }
    });
}

#[derive(Debug)]
pub struct TcpRetransmissionTelemetry {
    samplers: Vec<PlatformSampler>,
    source: TcpRetransmissionSource,
}

impl TcpRetransmissionTelemetry {
    fn new(samplers: Vec<PlatformSampler>, capture_errors: u64) -> Self {
        let source = match NATIVE_SOURCE {
            Some(native) if !samplers.is_empty() => native,
            Some(_) if capture_errors > 0 => TcpRetransmissionSource::SamplingError,
            Some(_) => TcpRetransmissionSource::UnsupportedTransport,
            None => TcpRetransmissionSource::UnsupportedPlatform,
        };
        Self { samplers, source }
    }

    #[cfg(any(test, feature = "test-support"))]
    #[doc(hidden)]
    pub fn unavailable_for_test() -> Self {
        Self::new(Vec::new(), 0)
    }

    pub fn observe(&mut self) -> TcpRetransmissionObservation {
        if !self.source.is_native() {
            return TcpRetransmissionObservation {
                source: self.source,
                sample: None,
            };
        }

        let mut retransmitted_segments = 0_u64;
        let mut segments_out = 0_u64;
        for sampler in &mut self.samplers {
            match sampler.delta() {
                Ok(delta) => {
                    retransmitted_segments =
                        retransmitted_segments.saturating_add(delta.retransmitted_segments);
                    segments_out = segments_out.saturating_add(delta.segments_out);
                }
                Err(error) => {
                    tracing::debug!(%error, "failed to sample TCP retransmission counters");
                    self.source = TcpRetransmissionSource::SamplingError;
                    return TcpRetransmissionObservation {
                        source: self.source,
                        sample: None,
                    };
                }
            }
        }

        let sample = (segments_out > 0).then(|| TcpRetransmissionSample {
            retransmitted_segments,
            segments_out,
            ratio: (retransmitted_segments as f64 / segments_out as f64).clamp(0.0, 1.0),
        });
        TcpRetransmissionObservation {
            source: self.source,
            sample,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct CounterDelta {
    retransmitted_segments: u64,
    segments_out: u64,
}

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
#[derive(Debug)]
struct PlatformSampler {
    socket: NativeSocket,
    previous: TcpCounters,
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
type NativeSocket = std::os::fd::OwnedFd;
#[cfg(windows)]
type NativeSocket = std::os::windows::io::OwnedSocket;

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
impl PlatformSampler {
    fn new(stream: &TcpStream) -> std::io::Result<Option<Self>> {
        #[cfg(unix)]
        let socket = std::os::fd::AsFd::as_fd(stream).try_clone_to_owned()?;
        #[cfg(windows)]
        let socket = std::os::windows::io::AsSocket::as_socket(stream).try_clone_to_owned()?;
        let previous = tcp_counters(&socket)?;
        Ok(Some(Self { socket, previous }))
    }

    fn delta(&mut self) -> std::io::Result<CounterDelta> {
        let current = tcp_counters(&self.socket)?;
        let delta = current.since(self.previous);
        self.previous = current;
        Ok(delta)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
#[derive(Debug)]
struct PlatformSampler;

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
impl PlatformSampler {
    fn new(_stream: &TcpStream) -> std::io::Result<Option<Self>> {
        Ok(None)
    }

    fn delta(&mut self) -> std::io::Result<CounterDelta> {
        Ok(CounterDelta {
            retransmitted_segments: 0,
            segments_out: 0,
        })
    }
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
struct TcpCounters {
    total_retransmissions: u32,
    segments_out: u32,
}

#[cfg(target_os = "linux")]
impl TcpCounters {
    fn since(self, previous: Self) -> CounterDelta {
        CounterDelta {
            retransmitted_segments: u64::from(
                self.total_retransmissions
                    .wrapping_sub(previous.total_retransmissions),
            ),
            segments_out: u64::from(self.segments_out.wrapping_sub(previous.segments_out)),
        }
    }
}

#[cfg(target_os = "linux")]
fn tcp_counters(socket: &std::os::fd::OwnedFd) -> std::io::Result<TcpCounters> {
    use std::mem::{MaybeUninit, offset_of, size_of};
    use std::os::fd::AsRawFd as _;

    let mut info = MaybeUninit::<libc::tcp_info>::zeroed();
    let mut length = size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: `info` points to writable storage of `length` bytes, `socket` is
    // an owned TCP descriptor, and Linux initializes the returned prefix.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            info.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let required = offset_of!(libc::tcp_info, tcpi_segs_out) + size_of::<u32>();
    if (length as usize) < required {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "Linux TCP_INFO does not expose segment counters",
        ));
    }
    // SAFETY: `getsockopt` succeeded and returned enough initialized bytes for
    // both fields read below; the remaining zeroed suffix is never inspected.
    let info = unsafe { info.assume_init() };
    Ok(TcpCounters {
        total_retransmissions: info.tcpi_total_retrans,
        segments_out: info.tcpi_segs_out,
    })
}

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy)]
struct TcpCounters {
    retransmitted_packets: u64,
    packets_out: u64,
}

#[cfg(target_os = "macos")]
impl TcpCounters {
    fn since(self, previous: Self) -> CounterDelta {
        CounterDelta {
            retransmitted_segments: self
                .retransmitted_packets
                .wrapping_sub(previous.retransmitted_packets),
            segments_out: self.packets_out.wrapping_sub(previous.packets_out),
        }
    }
}

/// `struct tcp_connection_info` from `<netinet/tcp.h>`. The 15 TFO flags are
/// one 32-bit bitfield word, so the 64-bit counters start at offset 56.
#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Clone, Copy)]
struct TcpConnectionInfo {
    state_and_scales: [u8; 4],
    options_through_rttvar: [u32; 12],
    fast_open_flags: u32,
    tx_packets: u64,
    tx_bytes: u64,
    tx_retransmit_bytes: u64,
    rx_packets: u64,
    rx_bytes: u64,
    rx_out_of_order_bytes: u64,
    tx_retransmit_packets: u64,
}

#[cfg(target_os = "macos")]
const _: () = {
    assert!(std::mem::size_of::<TcpConnectionInfo>() == 112);
    assert!(std::mem::offset_of!(TcpConnectionInfo, tx_packets) == 56);
};

#[cfg(target_os = "macos")]
fn tcp_counters(socket: &std::os::fd::OwnedFd) -> std::io::Result<TcpCounters> {
    use std::mem::{MaybeUninit, offset_of, size_of};
    use std::os::fd::AsRawFd as _;

    let mut info = MaybeUninit::<TcpConnectionInfo>::zeroed();
    let mut length = size_of::<TcpConnectionInfo>() as libc::socklen_t;
    // SAFETY: `info` points to writable storage of `length` bytes, `socket` is
    // an owned TCP descriptor, and the kernel initializes the returned prefix.
    let result = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_CONNECTION_INFO,
            info.as_mut_ptr().cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    let required = offset_of!(TcpConnectionInfo, tx_retransmit_packets) + size_of::<u64>();
    if (length as usize) < required {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "TCP_CONNECTION_INFO does not expose packet counters",
        ));
    }
    // SAFETY: `getsockopt` succeeded and returned the full structure; every
    // field is a plain integer.
    let info = unsafe { info.assume_init() };
    Ok(TcpCounters {
        retransmitted_packets: info.tx_retransmit_packets,
        packets_out: info.tx_packets,
    })
}

/// Windows reports bytes, so deltas become MSS-sized segment estimates.
#[cfg(windows)]
#[derive(Debug, Clone, Copy)]
struct TcpCounters {
    retransmitted_bytes: u32,
    bytes_out: u64,
    mss: u32,
}

#[cfg(windows)]
impl TcpCounters {
    fn since(self, previous: Self) -> CounterDelta {
        let mss = u64::from(self.mss.max(1));
        let retransmitted = u64::from(
            self.retransmitted_bytes
                .wrapping_sub(previous.retransmitted_bytes),
        );
        let out = self.bytes_out.wrapping_sub(previous.bytes_out);
        CounterDelta {
            retransmitted_segments: retransmitted.div_ceil(mss),
            segments_out: out.div_ceil(mss),
        }
    }
}

#[cfg(windows)]
fn tcp_counters(socket: &std::os::windows::io::OwnedSocket) -> std::io::Result<TcpCounters> {
    use std::mem::size_of;
    use std::os::windows::io::AsRawSocket as _;
    use windows_sys::Win32::Networking::WinSock::{SIO_TCP_INFO, TCP_INFO_v0, WSAIoctl};

    let version = 0_u32;
    let mut info = TCP_INFO_v0::default();
    let mut returned = 0_u32;
    // SAFETY: both buffers live across this synchronous call (no OVERLAPPED),
    // their lengths match their types, and `socket` is an owned TCP socket.
    let result = unsafe {
        WSAIoctl(
            socket.as_raw_socket() as usize,
            SIO_TCP_INFO,
            (&raw const version).cast(),
            size_of::<u32>() as u32,
            (&raw mut info).cast(),
            size_of::<TCP_INFO_v0>() as u32,
            &mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
    if result != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if (returned as usize) < size_of::<TCP_INFO_v0>() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "SIO_TCP_INFO returned a truncated TCP_INFO_v0",
        ));
    }
    Ok(TcpCounters {
        retransmitted_bytes: info.BytesRetrans,
        bytes_out: info.BytesOut,
        mss: info.Mss,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    async fn unsupported_platform_is_explicit() {
        let (value, mut telemetry) = collect(async { 7_u8 }).await;
        assert_eq!(value, 7);
        assert_eq!(
            telemetry.observe().source,
            TcpRetransmissionSource::UnsupportedPlatform
        );
    }

    #[tokio::test]
    #[cfg(any(target_os = "linux", target_os = "macos", windows))]
    async fn native_counters_sample_real_socket() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut byte = [0_u8; 1];
            stream.read_exact(&mut byte).await.unwrap();
            stream.write_all(&byte).await.unwrap();
        });

        let (mut stream, mut telemetry) = collect(async {
            let stream = TcpStream::connect(address).await.unwrap();
            record_stream(&stream);
            stream
        })
        .await;
        stream.write_all(&[1]).await.unwrap();
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).await.unwrap();
        let observation = telemetry.observe();

        assert_eq!(Some(observation.source), NATIVE_SOURCE);
        let sample = observation.sample.expect("outbound segment sample");
        assert!(sample.segments_out > 0);
        assert!(sample.ratio.is_finite());
        server.await.unwrap();
    }
}
