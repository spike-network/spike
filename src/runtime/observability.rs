//! Runtime event journal and component readiness.
//!
//! Data-plane components publish events and report readiness here; the
//! control plane only reads them.

pub(crate) mod events;
pub(crate) mod readiness;
pub(crate) mod refresh;
pub(crate) mod subscriber;
