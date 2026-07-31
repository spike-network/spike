//! Surge-compatible profile parsing and validation.

mod ast;
mod comment;
mod parse;
mod validate;

pub use ast::{
    classify_section, normalize_section_name, split_section_header, Entry, Meta, Profile, Section,
    SectionKind, BUILTIN_POLICIES,
};
pub use parse::{parse_file, parse_str, ParseError, ParseOptions};
pub use validate::{validate, Diagnostic, Severity, ValidateOptions, ValidationReport};
