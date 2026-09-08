//! Shared transport mechanics; routing, resolution and policy state stay in core.

pub(crate) mod datagram;
pub(crate) mod socket;
pub(crate) mod stream;
pub(crate) mod tcp_retransmission;
pub(crate) mod tls;

pub(crate) use datagram::PolicyDatagram;
