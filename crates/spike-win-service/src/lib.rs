//! Privileged Windows service that owns the Spike Wintun adapter.
//!
//! The application prepares a TUN plan with spike-core, asks this service to
//! create the adapter, receives the application end of a packet pipe, attaches
//! it to its Core, then asks the service to install routes and DNS. The
//! service only changes its own adapter, routes it journals, and one name
//! resolution policy rule; closing the control connection restores them.

pub mod layout;
pub mod plan;
pub mod protocol;
pub mod session;

#[cfg(windows)]
pub mod windows;
