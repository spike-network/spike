//! Native file operations: dependency-guarded management, renames and
//! file-reference edits.

pub mod management;
#[doc(hidden)]
pub mod materialize;
#[doc(hidden)]
pub mod named_tunnel_editor;
pub(crate) mod named_tunnel_sources;
#[doc(hidden)]
pub mod references;
#[doc(hidden)]
pub mod rename;
pub(crate) mod tailscale_editor;
