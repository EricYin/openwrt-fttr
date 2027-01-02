// Copyright 2026 Lazuli Kao / openwrt-fttr contributors
// SPDX-License-Identifier: Apache-2.0

//! Shared per-ONU retirement, quarantine, and carrier-withdrawal state machine
//! for OLT platform backends.
//!
//! Keeps transient in-flight deactivation (`retiring`) distinct from failed
//! hardware/carrier teardown (`quarantined`) across platforms so that:
//! - a retiring slot is reserved immediately and cannot be reused mid-teardown;
//! - healthy sibling ONUs are never faulted by another ONU's normal deactivation;
//! - genuine teardown failures are typed, logged uniformly, and tracked per step
//!   instead of being silently discarded with `let _ =`;
//! - completing one teardown step (for example backend deactivation) never
//!   accidentally clears an unresolved failure in another step (for example
//!   virtual-port carrier withdrawal).
//!
//! Platform escalation policy remains backend-specific:
//! - AN4475-G2 promotes any quarantined slot to a session-level fault (full reset),
//!   because FSL hardware tables are managed transactionally across the session.
//! - TYFZA1 keeps the slot quarantined and retries only the failed teardown steps
//!   with exponential backoff.
//! - HM2004-DU preserves its global discovery hold while `has_pending()` is true,
//!   cleans newly retiring slots immediately, and retries quarantined failures
//!   with exponential backoff.

use std::{
    collections::{BTreeMap, BTreeSet},
    io,
    ops::{BitOr, BitOrAssign},
    time::{Duration, Instant},
};

const INITIAL_RETRY_BACKOFF: Duration = Duration::from_secs(1);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(30);

/// Typed bitset of failed teardown steps for a quarantined ONU slot.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CleanupSteps(u8);

#[allow(dead_code)] // Individual helpers are used across mutually exclusive platform features.
impl CleanupSteps {
    /// No failed teardown steps (used for normal in-flight `retiring` slots).
    pub const NONE: Self = Self(0);
    /// Virtual port carrier withdrawal (`set_port_up(id, false)`).
    pub const CARRIER: Self = Self(1 << 0);
    /// OLT/FPGA backend deactivation (DBA/PLOAM/hardware clear).
    pub const BACKEND: Self = Self(1 << 1);

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl BitOr for CleanupSteps {
    type Output = Self;

    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for CleanupSteps {
    fn bitor_assign(&mut self, rhs: Self) {
        *self = self.union(rhs);
    }
}

/// Snapshot of a pending slot in [`SlotCleanupState`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct PendingSlot {
    pub id: u8,
    pub steps: CleanupSteps,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct QuarantineEntry {
    pending_steps: CleanupSteps,
    next_retry: Instant,
    delay: Duration,
    attempts: u8,
}

/// Per-ONU retirement and cleanup state shared by OLT platform backends.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(crate) struct SlotCleanupState {
    retiring: BTreeSet<u8>,
    quarantined: BTreeMap<u8, QuarantineEntry>,
}

#[allow(dead_code)] // Individual helpers are used across mutually exclusive platform features.
impl SlotCleanupState {
    pub fn new() -> Self {
        Self::default()
    }

    /// Marks `id` as retiring (cleanup in progress). Reserves the slot without
    /// treating the session as faulted or downgrading an existing quarantine.
    pub fn begin_retire(&mut self, id: u8) {
        if !self.quarantined.contains_key(&id) {
            self.retiring.insert(id);
        }
    }

    /// Promotes `id` to quarantined by merging `steps` into any existing failed
    /// steps and scheduling the next retry with exponential backoff from `now`.
    /// Passing [`CleanupSteps::NONE`] is a no-op for already-quarantined slots
    /// and completes a plain retiring slot immediately.
    pub fn mark_quarantined(&mut self, id: u8, steps: CleanupSteps, now: Instant) {
        if steps.is_empty() {
            if !self.quarantined.contains_key(&id) {
                self.retiring.remove(&id);
            }
            return;
        }
        self.record_failure(id, steps, true, now);
    }

    /// Replaces `id`'s pending failed steps after a retry attempt. Clears the
    /// slot if `remaining.is_empty()`, otherwise backs off exponentially from `now`.
    pub fn resolve_retry(&mut self, id: u8, remaining: CleanupSteps, now: Instant) {
        if remaining.is_empty() {
            self.complete(id);
            return;
        }
        self.record_failure(id, remaining, false, now);
    }

    fn record_failure(&mut self, id: u8, steps: CleanupSteps, merge: bool, now: Instant) {
        self.retiring.remove(&id);
        match self.quarantined.get_mut(&id) {
            Some(entry) => {
                entry.pending_steps = if merge {
                    entry.pending_steps | steps
                } else {
                    steps
                };
                entry.delay = (entry.delay * 2).min(MAX_RETRY_BACKOFF);
                entry.next_retry = now + entry.delay;
                entry.attempts = entry.attempts.saturating_add(1);
            }
            None => {
                self.quarantined.insert(
                    id,
                    QuarantineEntry {
                        pending_steps: steps,
                        next_retry: now + INITIAL_RETRY_BACKOFF,
                        delay: INITIAL_RETRY_BACKOFF,
                        attempts: 1,
                    },
                );
            }
        }
    }

    /// Marks `step` complete for `id`. If other failed steps remain in
    /// quarantine (for example `CARRIER` failed earlier while `BACKEND` just
    /// succeeded), the slot stays quarantined with only the remaining steps.
    pub fn complete_step(&mut self, id: u8, step: CleanupSteps) {
        if let Some(entry) = self.quarantined.get_mut(&id) {
            entry.pending_steps = entry.pending_steps.without(step);
            if entry.pending_steps.is_empty() {
                self.quarantined.remove(&id);
            }
        } else {
            self.retiring.remove(&id);
        }
    }

    /// Marks all teardown steps for `id` confirmed complete and releases the
    /// slot reservation.
    pub fn complete(&mut self, id: u8) {
        self.retiring.remove(&id);
        self.quarantined.remove(&id);
    }

    /// Returns true if `id` is either currently retiring or quarantined.
    pub fn is_reserved(&self, id: u8) -> bool {
        self.retiring.contains(&id) || self.quarantined.contains_key(&id)
    }

    /// Returns true if any slot is either retiring or quarantined.
    pub fn has_pending(&self) -> bool {
        !self.retiring.is_empty() || !self.quarantined.is_empty()
    }

    /// Returns true if any slot failed teardown and remains quarantined.
    pub fn has_quarantined(&self) -> bool {
        !self.quarantined.is_empty()
    }

    /// Returns true if any quarantined slot still has `step` pending.
    pub fn has_quarantined_step(&self, step: CleanupSteps) -> bool {
        self.quarantined
            .values()
            .any(|entry| entry.pending_steps.contains(step))
    }

    /// Returns the number of failed teardown attempts recorded for `id`
    /// (`0` if `id` is not quarantined).
    pub fn retry_attempts(&self, id: u8) -> u8 {
        self.quarantined.get(&id).map_or(0, |entry| entry.attempts)
    }

    /// Returns sorted quarantined slots whose retry backoff has elapsed.
    pub fn due_retries(&self, now: Instant) -> Vec<PendingSlot> {
        self.quarantined
            .iter()
            .filter_map(|(&id, entry)| {
                (now >= entry.next_retry).then_some(PendingSlot {
                    id,
                    steps: entry.pending_steps,
                })
            })
            .collect()
    }

    /// Returns sorted slots ready for work right now: all newly `retiring`
    /// slots (`CleanupSteps::NONE`) plus quarantined slots whose backoff elapsed.
    pub fn due_entries(&self, now: Instant) -> Vec<PendingSlot> {
        let mut out: Vec<PendingSlot> = self
            .retiring
            .iter()
            .map(|&id| PendingSlot {
                id,
                steps: CleanupSteps::NONE,
            })
            .collect();
        out.extend(self.due_retries(now));
        out.sort_by_key(|entry| entry.id);
        out
    }

    /// Returns sorted snapshots for all pending slots (both retiring and quarantined).
    pub fn pending_entries(&self) -> Vec<PendingSlot> {
        let mut out: Vec<PendingSlot> = self
            .retiring
            .iter()
            .map(|&id| PendingSlot {
                id,
                steps: CleanupSteps::NONE,
            })
            .collect();
        for (&id, entry) in &self.quarantined {
            out.push(PendingSlot {
                id,
                steps: entry.pending_steps,
            });
        }
        out.sort_by_key(|entry| entry.id);
        out
    }

    /// Clears all state (only after full hardware reinitialization).
    pub fn clear(&mut self) {
        self.retiring.clear();
        self.quarantined.clear();
    }
}

/// Withdraws an ONU's virtual port carrier and logs uniformly on error so
/// backends never silently ignore failed carrier revocation.
#[allow(dead_code)] // Used by platform runtime modules gated by Cargo features.
pub(crate) fn withdraw_carrier(
    platform_label: &str,
    id: u8,
    set_port_up: impl FnOnce(u8, bool) -> io::Result<()>,
) -> io::Result<()> {
    set_port_up(id, false).inspect_err(|error| {
        eprintln!("[-] {platform_label} ONU {id} VPORT withdrawal failed: {error}");
    })
}

/// Convenience wrapper around [`withdraw_carrier`] that maps success/failure
/// directly into [`CleanupSteps::NONE`] or [`CleanupSteps::CARRIER`].
#[allow(dead_code)] // Used by platform runtime modules gated by Cargo features.
pub(crate) fn withdraw_carrier_step(
    platform_label: &str,
    id: u8,
    set_port_up: impl FnOnce(u8, bool) -> io::Result<()>,
) -> CleanupSteps {
    if withdraw_carrier(platform_label, id, set_port_up).is_ok() {
        CleanupSteps::NONE
    } else {
        CleanupSteps::CARRIER
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retiring_and_quarantined_states_stay_distinct_and_release_cleanly() {
        let mut state = SlotCleanupState::new();
        let t0 = Instant::now();
        assert!(!state.has_pending());
        assert!(!state.has_quarantined());

        state.begin_retire(2);
        assert!(state.is_reserved(2));
        assert!(state.has_pending());
        assert!(!state.has_quarantined());
        assert_eq!(
            state.due_entries(t0),
            vec![PendingSlot {
                id: 2,
                steps: CleanupSteps::NONE,
            }]
        );
        assert!(state.due_retries(t0).is_empty());

        state.mark_quarantined(2, CleanupSteps::CARRIER, t0);
        // Repeated begin_retire or NONE must never downgrade a quarantined slot.
        state.begin_retire(2);
        state.mark_quarantined(2, CleanupSteps::NONE, t0);
        assert!(state.is_reserved(2));
        assert!(state.has_pending());
        assert!(state.has_quarantined());
        assert!(state.has_quarantined_step(CleanupSteps::CARRIER));
        assert!(!state.has_quarantined_step(CleanupSteps::BACKEND));
        assert_eq!(state.retry_attempts(2), 1);
        assert_eq!(
            state.pending_entries(),
            vec![PendingSlot {
                id: 2,
                steps: CleanupSteps::CARRIER,
            }]
        );

        // Not due before initial 1s backoff expires.
        assert!(state
            .due_entries(t0 + Duration::from_millis(999))
            .is_empty());
        assert_eq!(
            state.due_retries(t0 + Duration::from_secs(1)),
            vec![PendingSlot {
                id: 2,
                steps: CleanupSteps::CARRIER,
            }]
        );

        // Additional failing step merges in and backs off to 2s.
        let t1 = t0 + Duration::from_secs(1);
        state.mark_quarantined(2, CleanupSteps::BACKEND, t1);
        assert_eq!(state.retry_attempts(2), 2);
        assert!(state.has_quarantined_step(CleanupSteps::BACKEND));
        assert_eq!(
            state.pending_entries(),
            vec![PendingSlot {
                id: 2,
                steps: CleanupSteps::CARRIER | CleanupSteps::BACKEND,
            }]
        );
        assert!(state
            .due_retries(t1 + Duration::from_millis(1999))
            .is_empty());
        assert_eq!(
            state.due_retries(t1 + Duration::from_secs(2)),
            vec![PendingSlot {
                id: 2,
                steps: CleanupSteps::CARRIER | CleanupSteps::BACKEND,
            }]
        );

        // Completing one step preserves the other failing step.
        state.complete_step(2, CleanupSteps::BACKEND);
        assert!(state.has_quarantined());
        assert_eq!(
            state.pending_entries(),
            vec![PendingSlot {
                id: 2,
                steps: CleanupSteps::CARRIER,
            }]
        );

        // Resolving remaining step releases the slot.
        state.resolve_retry(2, CleanupSteps::NONE, t1 + Duration::from_secs(2));
        assert!(!state.is_reserved(2));
        assert!(!state.has_pending());
        assert!(!state.has_quarantined());
    }

    #[test]
    fn due_entries_runs_retiring_immediately_while_holding_quarantined_for_backoff() {
        let mut state = SlotCleanupState::new();
        let t0 = Instant::now();
        state.begin_retire(1);
        state.mark_quarantined(2, CleanupSteps::CARRIER, t0);

        assert_eq!(
            state.due_entries(t0 + Duration::from_millis(50)),
            vec![PendingSlot {
                id: 1,
                steps: CleanupSteps::NONE,
            }]
        );
        assert_eq!(
            state.due_entries(t0 + Duration::from_secs(1)),
            vec![
                PendingSlot {
                    id: 1,
                    steps: CleanupSteps::NONE,
                },
                PendingSlot {
                    id: 2,
                    steps: CleanupSteps::CARRIER,
                },
            ]
        );
    }

    #[test]
    fn backoff_caps_at_thirty_seconds() {
        let mut state = SlotCleanupState::new();
        let mut now = Instant::now();
        state.mark_quarantined(7, CleanupSteps::BACKEND, now);
        for _ in 0..8 {
            now += MAX_RETRY_BACKOFF;
            state.resolve_retry(7, CleanupSteps::BACKEND, now);
        }
        assert!(state.due_retries(now + Duration::from_secs(29)).is_empty());
        assert_eq!(
            state.due_retries(now + MAX_RETRY_BACKOFF),
            vec![PendingSlot {
                id: 7,
                steps: CleanupSteps::BACKEND,
            }]
        );
    }

    #[test]
    fn withdraw_carrier_helpers_report_error_and_step() {
        assert!(withdraw_carrier("TEST", 3, |id, up| {
            assert_eq!((id, up), (3, false));
            Ok(())
        })
        .is_ok());

        let err = withdraw_carrier("TEST", 4, |_, _| Err(io::Error::other("boom"))).unwrap_err();
        assert_eq!(err.to_string(), "boom");
        assert_eq!(
            withdraw_carrier_step("TEST", 5, |_, _| Ok(())),
            CleanupSteps::NONE
        );
        assert_eq!(
            withdraw_carrier_step("TEST", 6, |_, _| Err(io::Error::other("down failed"))),
            CleanupSteps::CARRIER
        );
    }
}
