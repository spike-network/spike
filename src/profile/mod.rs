//! Surge-compatible profile parsing and validation.

mod ast;
mod comment;
mod diag;
mod general;
mod group_schema;
mod parse;
mod proxy_schema;
mod rule_schema;
mod ruleset;
mod validate;

pub use ast::{
    classify_section, normalize_section_name, split_section_header, Entry, Meta, Profile, Section,
    SectionKind, BUILTIN_POLICIES,
};
pub use comment::{is_full_line_comment, strip_inline_comment};
pub use diag::{Diagnostic, Severity, ValidationReport};
pub use general::{
    check_general_value, is_known_general_key, lookup_general_key, validate_general_keys,
    GeneralKeySpec, GeneralPlatform, GeneralValueKind, GENERAL_KEYS,
};
pub use group_schema::{
    lookup_group_type, parse_group_body, validate_groups, GroupTypeSchema, ParsedGroup,
    COMMON_GROUP_PARAMS, GROUP_TYPES,
};
pub use parse::{parse_file, parse_str, ParseError, ParseOptions};
pub use proxy_schema::{
    lookup_proxy_type, parse_proxy_body, validate_proxies, ParsedProxy, ProxyLayout,
    ProxyTypeSchema, COMMON_PROXY_PARAMS, PROXY_TYPES,
};
pub use rule_schema::{
    collect_rules, lookup_rule_type, parse_rule_line, split_rule_csv, validate_rules, ParsedRule,
    RuleArity, RuleTypeSchema, FLAG_MODIFIERS, RULE_TYPES,
};
pub use ruleset::{
    collect_remote_ruleset_urls, expand_profile_rules, validate_rulesets, ExpandOptions,
    ExpandReport, ExpandedRule, BUILTIN_RULESETS,
};
pub use validate::{validate, ValidateOptions};
