//! Closed eligibility list: unknown or transforming adapters stay on buffered copy.
use crate::runtime::http_inspect::PrefixedStream;
use crate::runtime::inbound::ActivityStream;
use spike_transport::{AnyStream, MeteredStream, TcpConnection};
use std::{any::Any, sync::Arc};
use tokio::net::TcpStream;

pub(super) struct Prefix {
    pub bytes: Vec<u8>,
    // Number of identity wrappers outside the prefix-producing layer.
    pub depth: usize,
}

pub(super) trait RawIo: Send + Sync {
    fn socket(&self) -> &TcpStream;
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
        return supported(&stream.inner);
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
        return Box::new(ActivityStream {
            inner: into_raw(Box::new(stream.inner)),
            activity: stream.activity,
            role: stream.role,
        });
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
    fn socket(&self) -> &TcpStream {
        self
    }
}
impl RawIo for TcpConnection {
    fn socket(&self) -> &TcpStream {
        self.get_ref()
    }
}
impl RawIo for Box<dyn RawIo> {
    fn socket(&self) -> &TcpStream {
        (**self).socket()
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
    fn socket(&self) -> &TcpStream {
        self.get_ref().socket()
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
    fn socket(&self) -> &TcpStream {
        self.inner.socket()
    }
    fn received(&self, n: usize) {
        self.inner.received(n);
        self.record_read(n);
    }
    fn sent(&self, n: usize) {
        self.inner.sent(n);
        self.record_write(n);
    }
    fn prefixes(&mut self) -> Vec<Prefix> {
        let mut prefixes = self.inner.prefixes();
        for prefix in &mut prefixes {
            prefix.depth += 1;
        }
        prefixes
    }
    fn replayed(&self, depth: usize, n: usize) {
        self.inner.replayed(depth - 1, n);
        self.record_read(n);
    }
}
impl<S: RawIo> RawIo for PrefixedStream<S> {
    fn socket(&self) -> &TcpStream {
        self.get_ref().socket()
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
