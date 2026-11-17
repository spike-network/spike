//! Spike library crate.
//!
//! Profile parsing/validation plus a minimal mixed-port data plane.

#![recursion_limit = "256"]

pub use spike_profile::profile;
pub mod runtime;
#[doc(hidden)]
pub use runtime::editor_support;

pub(crate) use spike_profile::atomic_file;

pub use profile::{
    ParseOptions, Profile, Severity, ValidationReport, parse_file, parse_str, validate,
};
