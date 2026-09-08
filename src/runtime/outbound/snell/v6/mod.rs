//! Core adapter for Snell v6 reuse.

pub(crate) mod reuse;

pub use spike_snell::v6::Mode;

pub(crate) mod client {
    pub use spike_snell::v6::SnellV6Client;
}

#[cfg(test)]
pub(crate) use spike_snell::test_support::{CMD_CONNECT_V2, REPLY_TUNNEL, REQUEST_VERSION};

#[cfg(test)]
pub(crate) mod record {
    pub use spike_snell::test_support::{RawReader, RawWriter};
}
