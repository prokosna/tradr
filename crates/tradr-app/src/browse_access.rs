use std::collections::HashMap;
use std::sync::{Mutex, MutexGuard};

use tradr_core::DeviceId;

/// Remembers per authenticated device whether it is permitted to browse and modify this device's folder.
#[derive(Debug, Default)]
pub struct BrowseAccess {
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    revocations: u64,
    allowed: HashMap<DeviceId, bool>,
}

/// The rights in force when a peer's verification began, or its connection was accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccessEpoch(u64);

impl BrowseAccess {
    /// Starts with no recorded devices.
    pub fn new() -> Self {
        Self::default()
    }

    /// The current epoch. Read it before reading the Links a decision rests on.
    pub fn epoch(&self) -> AccessEpoch {
        AccessEpoch(self.lock().revocations)
    }

    /// Records access permission for a device, replacing any earlier grant.
    ///
    /// A decision made before the latest [`revoke_all`](Self::revoke_all) is dropped.
    pub fn record(&self, as_of: AccessEpoch, device: DeviceId, allowed: bool) {
        let mut state = self.lock();
        if as_of.0 == state.revocations {
            state.allowed.insert(device, allowed);
        }
    }

    /// Forgets every grant, so each peer has to connect and be verified again.
    ///
    /// Call it after a Link, its full access, or the signed-in account changes.
    pub fn revoke_all(&self) {
        let mut state = self.lock();
        state.revocations += 1;
        state.allowed.clear();
    }

    /// Whether the device has been recorded as allowed, returning false if unknown.
    pub fn allowed(&self, device: DeviceId) -> bool {
        self.lock().allowed.get(&device).copied().unwrap_or(false)
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}
