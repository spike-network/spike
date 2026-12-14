//! Closed eligibility list: unknown or transforming adapters stay on buffered copy.
use crate::runtime::stats::activity::ActivityStream;
use crate::runtime::transport::PrefixedStream;
use spike_transport::{AnyStream, MeteredStream, TcpConnection};
use std::{
    any::Any,
    io,
    os::fd::{AsFd, AsRawFd, RawFd},
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{io::Interest, net::TcpStream};

pub(super) struct Prefix {
    pub bytes: Vec<u8>,
    // Number of identity wrappers outside the prefix-producing layer.
    pub depth: usize,
}

pub(super) trait RawIo: Send + Sync {
    fn raw_fd(&self) -> RawFd;
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize>;
    fn try_write(&self, buf: &[u8]) -> io::Result<usize>;
    fn try_io(
        &self,
        interest: Interest,
        f: &mut dyn FnMut() -> io::Result<usize>,
    ) -> io::Result<usize>;
    fn received(&self, _: usize) {}
    fn sent(&self, _: usize) {}
    fn prefixes(&mut self) -> Vec<Prefix> {
        Vec::new()
    }
    fn replayed(&self, _: usize, _: usize) {}
}

macro_rules! raw_types {
    ($m:ident, $s:ident) => {
        $m!($s;
            TcpStream, TcpConnection, MeteredStream<TcpStream>, MeteredStream<TcpConnection>,
            PrefixedStream<TcpStream>, PrefixedStream<MeteredStream<TcpStream>>,
            ActivityStream<TcpStream>, ActivityStream<MeteredStream<TcpStream>>,
            ActivityStream<PrefixedStream<TcpStream>>,
            ActivityStream<PrefixedStream<MeteredStream<TcpStream>>>,
            PrefixedStream<ActivityStream<TcpStream>>,
            PrefixedStream<ActivityStream<MeteredStream<TcpStream>>>
        )
    };
}

pub(super) fn supported(stream: &dyn Any) -> bool {
    if let Some(stream) = stream.downcast_ref::<AnyStream>() {
        return supported(stream.inner_any());
    }
    if let Some(stream) = stream.downcast_ref::<ActivityStream<AnyStream>>() {
        return supported(stream.get_ref());
    }
    macro_rules! matches_any {
        ($s:ident; $($t:ty),*) => { false $(|| $s.is::<$t>())* };
    }
    raw_types!(matches_any, stream)
}

fn into_raw(mut stream: Box<dyn Any + Send>) -> Box<dyn RawIo> {
    while stream.is::<AnyStream>() {
        stream = stream
            .downcast::<AnyStream>()
            .expect("checked stream type")
            .into_any();
    }
    if stream.is::<ActivityStream<AnyStream>>() {
        let stream = *stream
            .downcast::<ActivityStream<AnyStream>>()
            .expect("checked activity type");
        return Box::new(stream.map_inner(|inner| into_raw(Box::new(inner))));
    }
    macro_rules! take_box {
        ($s:ident; $($t:ty),*) => { $(if $s.is::<$t>() {
            return $s.downcast::<$t>().expect("checked raw stream type");
        })* };
    }
    raw_types!(take_box, stream);
    unreachable!("eligibility is checked before moving either relay input")
}

pub(super) struct Endpoint {
    pub io: Arc<dyn RawIo>,
    pub prefix: Vec<Prefix>,
}
impl Endpoint {
    pub fn new<S: Any + Send>(stream: S) -> Self {
        let mut io = into_raw(Box::new(stream));
        let prefix = io.prefixes();
        Self {
            io: Arc::from(io),
            prefix,
        }
    }
}

impl RawIo for TcpStream {
    fn raw_fd(&self) -> RawFd {
        self.as_raw_fd()
    }
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        TcpStream::poll_read_ready(self, cx)
    }
    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        TcpStream::poll_write_ready(self, cx)
    }
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        TcpStream::try_read(self, buf)
    }
    fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        TcpStream::try_write(self, buf)
    }
    fn try_io(
        &self,
        interest: Interest,
        f: &mut dyn FnMut() -> io::Result<usize>,
    ) -> io::Result<usize> {
        TcpStream::try_io(self, interest, f)
    }
}
impl RawIo for TcpConnection {
    fn raw_fd(&self) -> RawFd {
        self.as_fd().as_raw_fd()
    }
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        TcpConnection::poll_read_ready(self, cx)
    }
    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        TcpConnection::poll_write_ready(self, cx)
    }
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        TcpConnection::try_read(self, buf)
    }
    fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        TcpConnection::try_write(self, buf)
    }
    fn try_io(
        &self,
        interest: Interest,
        f: &mut dyn FnMut() -> io::Result<usize>,
    ) -> io::Result<usize> {
        TcpConnection::try_io(self, interest, f)
    }
}
impl RawIo for Box<dyn RawIo> {
    fn raw_fd(&self) -> RawFd {
        (**self).raw_fd()
    }
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        (**self).poll_read_ready(cx)
    }
    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        (**self).poll_write_ready(cx)
    }
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        (**self).try_read(buf)
    }
    fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        (**self).try_write(buf)
    }
    fn try_io(
        &self,
        interest: Interest,
        f: &mut dyn FnMut() -> io::Result<usize>,
    ) -> io::Result<usize> {
        (**self).try_io(interest, f)
    }
    fn received(&self, n: usize) {
        (**self).received(n);
    }
    fn sent(&self, n: usize) {
        (**self).sent(n);
    }
    fn prefixes(&mut self) -> Vec<Prefix> {
        (**self).prefixes()
    }
    fn replayed(&self, depth: usize, n: usize) {
        (**self).replayed(depth, n);
    }
}
impl<S: RawIo> RawIo for MeteredStream<S> {
    fn raw_fd(&self) -> RawFd {
        self.get_ref().raw_fd()
    }
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_ref().poll_read_ready(cx)
    }
    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_ref().poll_write_ready(cx)
    }
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.get_ref().try_read(buf)
    }
    fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        self.get_ref().try_write(buf)
    }
    fn try_io(
        &self,
        interest: Interest,
        f: &mut dyn FnMut() -> io::Result<usize>,
    ) -> io::Result<usize> {
        self.get_ref().try_io(interest, f)
    }
    fn received(&self, n: usize) {
        self.get_ref().received(n);
        self.record_received(n);
    }
    fn sent(&self, n: usize) {
        self.get_ref().sent(n);
        self.record_sent(n);
    }
}
impl<S: RawIo> RawIo for ActivityStream<S> {
    fn raw_fd(&self) -> RawFd {
        self.get_ref().raw_fd()
    }
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_ref().poll_read_ready(cx)
    }
    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_ref().poll_write_ready(cx)
    }
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.get_ref().try_read(buf)
    }
    fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        self.get_ref().try_write(buf)
    }
    fn try_io(
        &self,
        interest: Interest,
        f: &mut dyn FnMut() -> io::Result<usize>,
    ) -> io::Result<usize> {
        self.get_ref().try_io(interest, f)
    }
    fn received(&self, n: usize) {
        self.get_ref().received(n);
        self.record_read(n);
    }
    fn sent(&self, n: usize) {
        self.get_ref().sent(n);
        self.record_write(n);
    }
    fn prefixes(&mut self) -> Vec<Prefix> {
        let mut prefixes = self.get_mut().prefixes();
        for prefix in &mut prefixes {
            prefix.depth += 1;
        }
        prefixes
    }
    fn replayed(&self, depth: usize, n: usize) {
        self.get_ref().replayed(depth - 1, n);
        self.record_read(n);
    }
}
impl<S: RawIo> RawIo for PrefixedStream<S> {
    fn raw_fd(&self) -> RawFd {
        self.get_ref().raw_fd()
    }
    fn poll_read_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_ref().poll_read_ready(cx)
    }
    fn poll_write_ready(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.get_ref().poll_write_ready(cx)
    }
    fn try_read(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.get_ref().try_read(buf)
    }
    fn try_write(&self, buf: &[u8]) -> io::Result<usize> {
        self.get_ref().try_write(buf)
    }
    fn try_io(
        &self,
        interest: Interest,
        f: &mut dyn FnMut() -> io::Result<usize>,
    ) -> io::Result<usize> {
        self.get_ref().try_io(interest, f)
    }
    fn received(&self, n: usize) {
        self.get_ref().received(n);
    }
    fn sent(&self, n: usize) {
        self.get_ref().sent(n);
    }
    fn prefixes(&mut self) -> Vec<Prefix> {
        let bytes = self.take_prefix();
        let mut prefixes = Vec::new();
        if !bytes.is_empty() {
            prefixes.push(Prefix { bytes, depth: 0 });
        }
        let mut inner = self.get_mut().prefixes();
        for prefix in &mut inner {
            prefix.depth += 1;
        }
        prefixes.extend(inner);
        prefixes
    }
    fn replayed(&self, depth: usize, n: usize) {
        if depth > 0 {
            self.get_ref().replayed(depth - 1, n);
        }
    }
}
