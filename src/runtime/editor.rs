//! Profile editing, file management and named-tunnel publication.
//!
//! These modules plan and publish changes to profile files on disk. They read
//! runtime state but are not part of the data plane, and data-plane modules do
//! not depend on them.

pub mod control;
pub(super) mod domain_set_editor;
pub(super) mod general_service_preview;
pub(super) mod mtproto_editor;
#[doc(hidden)]
pub mod named_tunnel_proxy_editor;
#[doc(hidden)]
pub mod named_tunnel_proxy_sources;
pub mod profile_file_management;
pub use crate::runtime::profile_import;
#[doc(hidden)]
pub mod profile_reference_editor;
#[doc(hidden)]
pub mod profile_rename;
#[doc(hidden)]
pub mod profile_section_preview;
pub(super) mod profile_section_view;
pub use spike_profile_files::source_edit as profile_source_edit;
#[doc(hidden)]
pub mod profile_unlink;
#[doc(hidden)]
pub mod profile_unlink_transaction;
pub(super) mod tailscale_editor;
#[doc(hidden)]
pub mod tailscale_identities;
pub(crate) mod tailscale_publication;
