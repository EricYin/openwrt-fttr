//! Shared per-slot registration epoch registry for OLT backends.
//!
//! Ensures stale workers, OMCI sessions, PLOAM sends, and uncommitted business
//! transactions from a previous registration generation can never mutate or
//! revoke hardware belonging to a newly registered ONU reusing the same slot.

use std::{
    collections::BTreeMap,
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

#[allow(dead_code)] // Shared primitive used by HM2004-DU and future backends (e.g. G7615AV5).
pub(crate) struct SlotEpochRegistry {
    next_epoch: AtomicU64,
    active: Mutex<BTreeMap<u8, u64>>,
}

#[allow(dead_code)]
impl SlotEpochRegistry {
    pub const fn new() -> Self {
        Self {
            next_epoch: AtomicU64::new(1),
            active: Mutex::new(BTreeMap::new()),
        }
    }

    /// Assigns a fresh monotonic registration epoch to `slot` and marks it active.
    pub fn activate(&self, slot: u8) -> u64 {
        let epoch = self.next_epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut map) = self.active.lock() {
            map.insert(slot, epoch);
        }
        epoch
    }

    /// Invalidates `slot`'s active registration epoch.
    pub fn deactivate(&self, slot: u8) {
        if let Ok(mut map) = self.active.lock() {
            map.remove(&slot);
        }
    }

    /// Invalidates all active registration epochs (e.g. optical TX down or FPGA reload).
    pub fn clear_all(&self) {
        if let Ok(mut map) = self.active.lock() {
            map.clear();
        }
    }

    /// Returns the currently active epoch for `slot`, if any.
    pub fn current(&self, slot: u8) -> Option<u64> {
        self.active
            .lock()
            .ok()
            .and_then(|map| map.get(&slot).copied())
    }

    /// Verifies that `slot` is active and (when `expected` is `Some`) still on the
    /// exact registration epoch `expected`.
    ///
    /// When `expected` is `None` (standalone CLI diagnostics outside the daemon loop),
    /// returns `Ok(current_or_zero)` only if the registry has not been populated, or
    /// returns the active epoch when the daemon owns the slot.
    pub fn verify_daemon(&self, slot: u8, expected: Option<u64>) -> io::Result<u64> {
        let current = self.current(slot);
        match (current, expected) {
            (Some(cur), None) => Ok(cur),
            (Some(cur), Some(exp)) if cur == exp => Ok(cur),
            _ => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "ONU registration epoch is no longer active",
            )),
        }
    }

    /// Like [`Self::verify_daemon`], but when `expected` is `None` (standalone CLI
    /// tool outside the daemon) allows unbound access returning `Ok(None)`.
    pub fn check_optional(&self, slot: u8, expected: Option<u64>) -> io::Result<Option<u64>> {
        match expected {
            None => Ok(self.current(slot)),
            Some(exp) => self.verify_daemon(slot, Some(exp)).map(Some),
        }
    }

    /// Runs a short slot operation while the registration cannot change. An
    /// unbound caller without an active registration does not run the operation.
    pub fn with_active<T>(
        &self,
        slot: u8,
        expected: Option<u64>,
        operation: impl FnOnce(u64) -> io::Result<T>,
    ) -> io::Result<Option<T>> {
        let active = self
            .active
            .lock()
            .map_err(|_| io::Error::other("ONU registration epoch lock poisoned"))?;
        match (active.get(&slot).copied(), expected) {
            (Some(epoch), None) => operation(epoch).map(Some),
            (Some(epoch), Some(expected)) if epoch == expected => operation(epoch).map(Some),
            (None, None) => Ok(None),
            _ => Err(io::Error::new(
                io::ErrorKind::NotConnected,
                "ONU registration epoch is no longer active",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_reuse_invalidates_previous_epoch_and_accepts_new_epoch() {
        let reg = SlotEpochRegistry::new();
        assert_eq!(reg.current(2), None);
        assert!(reg.verify_daemon(2, None).is_err());

        let e1 = reg.activate(2);
        assert_eq!(reg.current(2), Some(e1));
        assert_eq!(reg.verify_daemon(2, Some(e1)).unwrap(), e1);

        reg.deactivate(2);
        assert!(reg.verify_daemon(2, Some(e1)).is_err());

        let e2 = reg.activate(2);
        assert!(e2 > e1);
        assert!(reg.verify_daemon(2, Some(e1)).is_err());
        assert_eq!(reg.verify_daemon(2, Some(e2)).unwrap(), e2);

        reg.clear_all();
        assert!(reg.verify_daemon(2, Some(e2)).is_err());
    }
}
