//! Named Tailscale source editing, login identity maintenance and the save
//! publication journal.

pub(crate) use crate::file::tailscale_editor as editor;
pub mod identities;
pub(crate) mod publication;
