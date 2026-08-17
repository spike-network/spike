//! Bounded HTTP inspection: MITM, URL Rewrite, and Header Rewrite.

pub(crate) mod mitm;
pub(crate) mod rewrite;

use crate::profile::Profile;
use anyhow::Result;
use std::sync::Arc;

pub(crate) use mitm::MitmRuntime;
pub(crate) use rewrite::{RewriteRules, UrlRewriteOutcome};

#[derive(Clone, Default)]
pub(crate) struct HttpInspectConfig {
    pub rewrite: RewriteRules,
    pub mitm: Option<Arc<MitmRuntime>>,
}

impl HttpInspectConfig {
    pub(crate) fn from_profile(profile: &Profile) -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            rewrite: RewriteRules::from_profile(profile)?,
            mitm: MitmRuntime::from_profile(profile)?,
        }))
    }

    pub(crate) fn enabled(&self) -> bool {
        !self.rewrite.url.is_empty() || !self.rewrite.headers.is_empty() || self.mitm.is_some()
    }
}
