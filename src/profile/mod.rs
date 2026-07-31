//! Surge-compatible profile parsing and validation.

mod ast;
mod comment;
mod diag;
mod general;
mod parse;
mod proxy_schema;
mod validate;

pub use ast::{
    classify_section, normalize_section_name, split_section_header, Entry, Meta, Profile, Section,
    SectionKind, BUILTIN_POLICIES,
};
pub use diag::{Diagnostic, Severity, ValidationReport};
pub use general::{
    check_general_value, is_known_general_key, lookup_general_key, validate_general_keys,
    GeneralKeySpec, GeneralPlatform, GeneralValueKind, GENERAL_KEYS,
};
pub use parse::{parse_file, parse_str, ParseError, ParseOptions};
pub use proxy_schema::{
    lookup_proxy_type, parse_proxy_body, validate_proxies, ParsedProxy, ProxyLayout, ProxyTypeSchema,
    COMMON_PROXY_PARAMS, PROXY_TYPES,
};
pub use validate::{validate, ValidateOptions};
