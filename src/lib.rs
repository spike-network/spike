//! Spike library crate.
//!
//! Profile parsing/validation plus a minimal mixed-port data plane.

pub mod profile;
pub mod runtime;

pub use profile::{
    parse_file, parse_str, validate, ParseOptions, Profile, Severity, ValidationReport,
};
