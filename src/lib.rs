//! Spike library crate.
//!
//! Profile parsing/validation plus a minimal mixed-port data plane.

#![recursion_limit = "256"]

pub use spike_profile::profile;
pub mod runtime;

pub(crate) use spike_profile::atomic_file;

// Embedded spike-web SPA assets (brotli payloads, no runtime brotli dep).
mod embedded;

pub use profile::{
    ParseOptions, Profile, Severity, ValidationReport, parse_file, parse_str, validate,
};
