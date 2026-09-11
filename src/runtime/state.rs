//! Persistent runtime state stores.

pub(crate) use spike_state::{
    DeviceStore, FakeIpStore, GroupRuntimeStore, PersistedFakeIpLease, PersistedGroupMemberState,
    PersistedGroupRuntimeState, PersistedGroupState, PersistedProbeRouteState,
    PersistedProbeSnapshot, PersistedSmartSiteState, SelectionStore,
};
