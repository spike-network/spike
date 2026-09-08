//! Linux TCP retransmission sampling for smart-policy scoring.
//!
//! A smart dial may wrap its physical TCP socket in several protocol layers.
//! Rather than teaching every wrapper how to expose a file descriptor, the
//! centralized TCP connector records sockets in a task-local collector while
//! the dial is being built. Unsupported platforms and transports remain
//! explicit and never synthesize packet-loss samples.

use std::future::Future;
use std::sync::{Arc, Mutex};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum TcpRetransmissionSource {
    #[default]
    NotObserved,
    LinuxTcpInfo,
    #[cfg_attr(target_os = "linux", allow(dead_code))]
    UnsupportedPlatform,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    UnsupportedTransport,
    SamplingError,
}

impl TcpRetransmissionSource {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotObserved => "not-observed",
            Self::LinuxTcpInfo => "linux-tcp-info",
            Self::UnsupportedPlatform => "unsupported-platform",
            Self::UnsupportedTransport => "unsupported-transport",
            Self::SamplingError => "sampling-error",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct TcpRetransmissionSample {
    pub(crate) retransmitted_segments: u64,
    pub(crate) segments_out: u64,
    pub(crate) ratio: f64,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct TcpRetransmissionObservation {
    pub(crate) source: TcpRetransmissionSource,
    pub(crate) sample: Option<TcpRetransmissionSample>,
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
pub(crate) async fn collect<F, T>(operation: F) -> (T, TcpRetransmissionTelemetry)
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
pub(crate) struct TcpRetransmissionTelemetry {
    samplers: Vec<PlatformSampler>,
    source: TcpRetransmissionSource,
}

impl TcpRetransmissionTelemetry {
    fn new(samplers: Vec<PlatformSampler>, capture_errors: u64) -> Self {
        #[cfg(target_os = "linux")]
        let source = if !samplers.is_empty() {
            TcpRetransmissionSource::LinuxTcpInfo
        } else if capture_errors > 0 {
            TcpRetransmissionSource::SamplingError
        } else {
            TcpRetransmissionSource::UnsupportedTransport
        };
        #[cfg(not(target_os = "linux"))]
        let source = {
            let _ = capture_errors;
            TcpRetransmissionSource::UnsupportedPlatform
        };
        Self { samplers, source }
    }

    #[cfg(test)]
    pub(crate) fn unavailable_for_test() -> Self {
        Self::new(Vec::new(), 0)
    }

    pub(crate) fn observe(&mut self) -> TcpRetransmissionObservation {
        if self.source != TcpRetransmissionSource::LinuxTcpInfo {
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

#[cfg(target_os = "linux")]
#[derive(Debug)]
struct PlatformSampler {
    socket: std::os::fd::OwnedFd,
    previous: TcpCounters,
}

#[cfg(target_os = "linux")]
impl PlatformSampler {
    fn new(stream: &TcpStream) -> std::io::Result<Option<Self>> {
        use std::os::fd::AsFd as _;

        let socket = stream.as_fd().try_clone_to_owned()?;
        let previous = tcp_counters(&socket)?;
        Ok(Some(Self { socket, previous }))
    }

    fn delta(&mut self) -> std::io::Result<CounterDelta> {
        let current = tcp_counters(&self.socket)?;
        let delta = CounterDelta {
            retransmitted_segments: u64::from(
                current
                    .total_retransmissions
                    .wrapping_sub(self.previous.total_retransmissions),
            ),
            segments_out: u64::from(
                current
                    .segments_out
                    .wrapping_sub(self.previous.segments_out),
            ),
        };
        self.previous = current;
        Ok(delta)
    }
}

#[cfg(not(target_os = "linux"))]
#[derive(Debug)]
struct PlatformSampler;

#[cfg(not(target_os = "linux"))]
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[cfg(not(target_os = "linux"))]
    async fn unsupported_platform_is_explicit() {
        let (value, mut telemetry) = collect(async { 7_u8 }).await;
        assert_eq!(value, 7);
        assert_eq!(
            telemetry.observe().source,
            TcpRetransmissionSource::UnsupportedPlatform
        );
    }

    #[tokio::test]
    #[cfg(target_os = "linux")]
    async fn linux_tcp_info_samples_real_socket_counters() {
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

        assert_eq!(observation.source, TcpRetransmissionSource::LinuxTcpInfo);
        let sample = observation.sample.expect("outbound segment sample");
        assert!(sample.segments_out > 0);
        assert!(sample.ratio.is_finite());
        server.await.unwrap();
    }
}
