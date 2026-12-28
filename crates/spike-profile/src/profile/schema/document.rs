//! Bounds and references every reader of a profile document shares, the
//! line parser and the YAML conversion alike.

pub const MAX_PROFILE_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;
pub(in crate::profile) const MAX_PROFILE_EXPANDED_BYTES: usize = 32 * 1024 * 1024;

pub(in crate::profile) fn looks_like_url(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}
