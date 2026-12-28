//! Shared per-slot registration epoch registry and validation helpers for OLT backends.
//!
//! Ensures stale workers, OMCI sessions, PLOAM sends, and uncommitted business
//! transactions from a previous registration generation can never mutate or
//! revoke hardware belonging to a newly registered ONU reusing the same slot.
//!
//! `SlotEpochRegistry` owns standalone active-epoch state for HM2004-DU and
//! future backends. FiberHome AN4475-G2 and Tianyi TYFZA1 co-locate epochs with
//! their session/slot state to preserve platform lock ordering; all three share
//! [`validate_epoch`] and [`check_optional_epoch`] validation semantics.

use std::{
    collections::BTreeMap,
    io,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
};

pub(crate) fn inactive_registration() -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        "ONU registration epoch is no longer active",
    )
}

/// Validates a platform-provided active registration epoch against an optional
/// expected epoch. A missing active registration or stale expected epoch fails.
pub(crate) fn validate_epoch(current: Option<u64>, expected: Option<u64>) -> io::Result<u64> {
    match (current, expected) {
        (Some(active), None) => Ok(active),
        (Some(active), Some(expected)) if active == expected => Ok(active),
        _ => Err(inactive_registration()),
    }
}

/// Optional form for standalone diagnostics/transports: an unbound caller
/// (`expected == None`) reports the current epoch, which may be absent; a bound
/// epoch still requires an exact active match.
pub(crate) fn check_optional_epoch(
    current: Option<u64>,
    expected: Option<u64>,
) -> io::Result<Option<u64>> {
    match expected {
        None => Ok(current),
        Some(_) => validate_epoch(current, expected).map(Some),
    }
}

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
        validate_epoch(self.current(slot), expected)
    }

    /// Like [`Self::verify_daemon`], but when `expected` is `None` (standalone CLI
    /// tool outside the daemon) allows unbound access returning the current epoch.
    pub fn check_optional(&self, slot: u8, expected: Option<u64>) -> io::Result<Option<u64>> {
        check_optional_epoch(self.current(slot), expected)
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
            _ => Err(inactive_registration()),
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

    #[test]
    fn shared_epoch_validation_matches_registry_rules() {
        assert_eq!(validate_epoch(Some(4), Some(4)).unwrap(), 4);
        assert_eq!(validate_epoch(Some(4), None).unwrap(), 4);
        assert!(validate_epoch(None, None).is_err());
        assert!(validate_epoch(Some(4), Some(3)).is_err());
        let error = validate_epoch(None, Some(4)).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::NotConnected);
        assert_eq!(check_optional_epoch(None, None).unwrap(), None);
        assert_eq!(check_optional_epoch(Some(4), None).unwrap(), Some(4));
        assert!(check_optional_epoch(None, Some(4)).is_err());
    }
}
