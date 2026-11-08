//! Private-file primitives shared by Spike's stores and file transactions:
//! physical file identities, owner-only checks and, on Windows, the owner and
//! DACL helpers behind them.

pub mod identity;
pub mod private;
#[cfg(windows)]
pub mod windows;
