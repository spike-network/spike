//! Spike library crate.
//!
//! Phase 0 focuses on Surge-compatible **profile parsing and validation**.

pub mod profile;

pub use profile::{parse_file, parse_str, validate, ParseOptions, Profile, Severity, ValidationReport};
