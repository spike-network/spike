//! Profile file layer below the runtime: bounded reads of profiles and their
//! local dependencies, content and identity fingerprints, and the checks that
//! bind a native source edit to the files it was planned against.
pub mod fingerprint;
pub mod read;
pub mod source_edit;

#[cfg(test)]
mod scratch;
