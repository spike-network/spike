//! Compatibility path for the shared stream contract.
#[allow(unused_imports)]
pub use super::transport::stream::{AnyStream, AsyncRw};
#[allow(unused_imports)]
pub(crate) use super::transport::stream::{OutboundRoute, format_route_chain};
