# spike-profile

`spike-profile` is an unpublished workspace crate containing profile parsing,
schema validation, include and module expansion, and managed-profile support.

The runtime depends on this crate, while this crate does not depend on runtime
or control-plane code. `spike-core` re-exports its public profile module to
preserve the existing `spike_core::profile` API.
