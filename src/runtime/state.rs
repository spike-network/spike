//! Persistent runtime state stores.

pub use spike_state::GroupRuntimeStore;
pub use spike_state::PersistedGroupRuntimeState;
pub use spike_state::SelectionStore;
pub(crate) use spike_state::{
    DeviceStore, FakeIpStore, PersistedFakeIpLease, PersistedGroupMemberState, PersistedGroupState,
    PersistedProbeRouteState, PersistedProbeSnapshot, PersistedSmartSiteState,
};
