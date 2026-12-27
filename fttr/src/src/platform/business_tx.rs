//! Shared multi-platform OMCC session vs business datapath transaction contract.
//!
//! References:
//! - ITU-T G.984.3 §5.5.3–§5.5.5, §9.2.3.10 (`Assign_Alloc-ID 0x0A`), §9.2.3.14 (`Configure_Port-ID 0x0E`)
//! - ITU-T G.988 §9.2.2 (ME 262 T-CONT), Annex B.1–B.2 (OMCC lifecycle)
//!
//! Architectural separation enforced across all OLT backends:
//! 1. **OMCC management sessions** ([`OmccSessionGuard`]): provide epoch-validated OMCC
//!    management access for inventory, MIB upload, health probes, telemetry, FEC,
//!    and reboot. A backend may initialize the registration's management grants.
//!    Opening or dropping a management session NEVER transmits business
//!    `0x0A Assign_Alloc-ID`, NEVER programs business DBA grant floors, and NEVER
//!    revokes persistent business forwarding.
//! 2. **Business provisioning transactions** ([`BusinessTransaction`]): follow the
//!    standard ITU-T G.984.3 / G.988 sequence:
//!    `prepare_business_alloc()` -> OMCI ME 262/268/266/47/171 write & readback ->
//!    optional `configure_grant_floors()` -> `commit()`.
//!    Dropping an uncommitted transaction rolls back ONLY hardware changes owned by
//!    this transaction on the same registration epoch, never destroying previously
//!    committed business or touching a newly registered ONU on the same slot.

use std::{collections::BTreeMap, io, sync::Mutex};

/// Tracks the registration epoch for which each ONU slot currently has a committed
/// business datapath.
///
/// Shared across OLT backends (AN4475-G2, TYFZA1, future backends) so a failed
/// provisioning retry on an already-working registration epoch never tears down
/// the live datapath, while a fresh registration epoch automatically begins
/// uncommitted without relying on separate offline cleanup hooks.
#[allow(dead_code)] // Used by AN4475-G2, TYFZA1, and future backends.
pub(crate) struct CommittedBusinessEpochs {
    epochs: Mutex<BTreeMap<u8, u64>>,
}

#[allow(dead_code)]
impl CommittedBusinessEpochs {
    pub const fn new() -> Self {
        Self {
            epochs: Mutex::new(BTreeMap::new()),
        }
    }

    pub fn is_committed(&self, slot: u8, epoch: u64) -> bool {
        self.epochs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&slot)
            .copied()
            == Some(epoch)
    }

    pub fn mark_committed(&self, slot: u8, epoch: u64) {
        self.epochs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(slot, epoch);
    }

    pub fn clear(&self, slot: u8, expected_epoch: Option<u64>) {
        let mut map = self.epochs.lock().unwrap_or_else(|e| e.into_inner());
        match expected_epoch {
            Some(epoch) if map.get(&slot).copied() == Some(epoch) => {
                map.remove(&slot);
            }
            None => {
                map.remove(&slot);
            }
            _ => {}
        }
    }

    pub fn clear_all(&self) {
        self.epochs
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear();
    }
}

/// OMCC management access guard, independent of business provisioning.
///
/// Dropping this guard never revokes persistent business DBA / GEM forwarding.
pub trait OmccSessionGuard {}

/// Lightweight no-op guard when OMCC grants belong to the registration and
/// don't need to be restored when a session ends.
pub(crate) struct EpochOmccGuard;
impl OmccSessionGuard for EpochOmccGuard {}

/// How the platform satisfied G.984.3 §9.2.3.10 business Alloc-ID preparation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllocPreparation {
    /// Hardware OLT MAC automatically assigns the slot's business Alloc-ID during
    /// ranging (e.g. Tianyi TYFZA1 Pango P2GL Gen1); software need not inject `0x0A`.
    HardwareManaged,
    /// Software transmitted G.984.3 §9.2.3.10 `Assign_Alloc-ID` (`0x0A`) downstream
    /// PLOAM for the slot's business Alloc-ID.
    SoftwarePloamSent,
    /// Software transmitted `Assign_Alloc-ID` (`0x0A`) and observed a matching
    /// G.984.3 §9.2.4.9 upstream `Acknowledge` (`0x09`).
    SoftwarePloamAcknowledged,
}

/// Honest outcome of requesting bounded numeric grant floors on a platform.
///
/// Platforms that do not expose numeric byte grant floors return
/// [`GrantFloorEffect::UnsupportedByPlatform`] rather than silently claiming a
/// byte floor was programmed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantFloorEffect {
    Applied {
        management: Option<u16>,
        business: Option<u16>,
    },
    UnsupportedByPlatform,
}

/// Lifecycle phases of a single [`BusinessTransaction`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BusinessTxPhase {
    /// Opened; no business hardware state has been modified by this transaction yet.
    Idle,
    /// Business Alloc-ID has been prepared (via hardware MAC or `0x0A` PLOAM) before OMCI writes.
    AllocPrepared(AllocPreparation),
    /// Business DBA / GEM forwarding commit is in progress (or failed mid-write).
    Committing,
    /// Business datapath committed and persisted; `Drop` performs no rollback.
    Committed,
    /// Explicitly rolled back or revoked; `Drop` performs no further rollback.
    RolledBack,
}

/// Shared state machine embedded by all OLT backends' [`BusinessTransaction`]
/// implementations, replacing ad-hoc `(business_modified, disarmed)` booleans.
///
/// Tracks two distinct facts:
/// - `datapath_mutated`: whether THIS transaction has written local OLT DBA /
///   GEM / FPGA hardware registers (merely sending downstream `0x0A` PLOAM does
///   NOT mutate local OLT DBA/GEM programming).
/// - `already_committed_before_tx`: whether this registration epoch already had
///   a committed business datapath before this retry began.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BusinessTxState {
    phase: BusinessTxPhase,
    datapath_mutated: bool,
    already_committed_before_tx: bool,
    management_floor: Option<u16>,
    business_floor: Option<u16>,
}

impl Default for BusinessTxState {
    fn default() -> Self {
        Self::new()
    }
}

impl BusinessTxState {
    pub const fn new() -> Self {
        Self::with_existing_business(false)
    }

    pub const fn with_existing_business(already_committed_before_tx: bool) -> Self {
        Self {
            phase: BusinessTxPhase::Idle,
            datapath_mutated: false,
            already_committed_before_tx,
            management_floor: None,
            business_floor: None,
        }
    }

    pub const fn phase(&self) -> BusinessTxPhase {
        self.phase
    }

    pub const fn already_committed_before_tx(&self) -> bool {
        self.already_committed_before_tx
    }

    pub const fn management_floor(&self) -> Option<u16> {
        self.management_floor
    }

    pub const fn business_floor(&self) -> Option<u16> {
        self.business_floor
    }

    pub fn set_requested_floors(&mut self, management: Option<u16>, business: Option<u16>) {
        if let Some(m) = management {
            self.management_floor = Some(m);
        }
        if let Some(b) = business {
            self.business_floor = Some(b);
        }
    }

    /// Marks local OLT hardware as mutated by THIS transaction BEFORE executing a
    /// side-effecting register/DBA write outside `commit` (e.g. HM2004-DU prepare
    /// or grant-floor writes), so any subsequent partial failure restores hardware
    /// on `Drop`.
    pub fn mark_hardware_touched(&mut self) {
        self.datapath_mutated = true;
    }

    /// Executes `prepare` at most once per transaction (idempotent once prepared or committed).
    ///
    /// Note: Sending a downstream G.984.3 `0x0A Assign_Alloc-ID` PLOAM does NOT by
    /// itself mutate local OLT DBA/GEM hardware; therefore `prepare_once` does NOT
    /// arm local DBA/GEM teardown. Backends that also write local OLT registers
    /// during prepare (such as HM2004-DU) must call [`Self::mark_hardware_touched`]
    /// BEFORE their first register write.
    pub fn prepare_once(
        &mut self,
        prepare: impl FnOnce() -> io::Result<AllocPreparation>,
    ) -> io::Result<AllocPreparation> {
        match self.phase {
            BusinessTxPhase::AllocPrepared(prep) => Ok(prep),
            BusinessTxPhase::Committed => Ok(AllocPreparation::SoftwarePloamSent),
            BusinessTxPhase::RolledBack => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "business transaction already rolled back",
            )),
            BusinessTxPhase::Idle | BusinessTxPhase::Committing => {
                let prep = prepare()?;
                self.phase = BusinessTxPhase::AllocPrepared(prep);
                Ok(prep)
            }
        }
    }

    /// Executes `commit` at most once per transaction. Marks local hardware mutated
    /// BEFORE running `commit` so a partial failure stays armed for rollback on `Drop`.
    pub fn commit_once(&mut self, commit: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        match self.phase {
            BusinessTxPhase::Committed => Ok(()),
            BusinessTxPhase::RolledBack => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot commit a rolled-back business transaction",
            )),
            BusinessTxPhase::Idle
            | BusinessTxPhase::AllocPrepared(_)
            | BusinessTxPhase::Committing => {
                self.datapath_mutated = true;
                self.phase = BusinessTxPhase::Committing;
                commit()?;
                self.phase = BusinessTxPhase::Committed;
                Ok(())
            }
        }
    }

    /// True when `Drop` must restore a pre-transaction hardware snapshot (such as
    /// HM2004-DU saved FPGA registers) because this transaction wrote local hardware
    /// and did not commit.
    pub const fn needs_snapshot_restore(&self) -> bool {
        self.datapath_mutated
            && !matches!(
                self.phase,
                BusinessTxPhase::Committed | BusinessTxPhase::RolledBack
            )
    }

    /// True when `Drop` must destructively tear down local business DBA/GEM for this
    /// slot (AN4475-G2, TYFZA1).
    ///
    /// Returns `false` if:
    /// - this attempt only sent `0x0A` PLOAM without mutating local DBA/GEM,
    /// - this registration epoch already had a committed business datapath before
    ///   this retry started (preserving the working datapath), or
    /// - this transaction already committed or rolled back.
    pub const fn needs_rollback(&self) -> bool {
        self.needs_snapshot_restore() && !self.already_committed_before_tx
    }

    /// Records completion of rollback so cleanup never runs twice.
    pub fn mark_rolled_back(&mut self) {
        self.phase = BusinessTxPhase::RolledBack;
    }
}

/// Platform-neutral business datapath provisioning transaction.
pub trait BusinessTransaction {
    /// Step 1 (G.984.3 §5.5.3–§5.5.5, §9.2.3.10): ensure the ONU knows this slot's
    /// extra business Alloc-ID BEFORE OMCI binds ME 262 (`T-CONT`).
    fn prepare_business_alloc(&mut self) -> io::Result<AllocPreparation>;

    /// Optional model-scoped grant floor policy (bytes). Backends that do not
    /// implement numeric byte grant floors return [`GrantFloorEffect::UnsupportedByPlatform`].
    fn configure_grant_floors(
        &mut self,
        management: Option<u16>,
        business: Option<u16>,
    ) -> io::Result<GrantFloorEffect>;

    /// Step 3: atomically validate the registration epoch and enable/persist
    /// hardware DBA and GEM forwarding for this ONU.
    fn commit(&mut self) -> io::Result<()>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn untouched_transaction_never_triggers_rollback_on_drop() {
        let state = BusinessTxState::new();
        assert_eq!(state.phase(), BusinessTxPhase::Idle);
        assert!(!state.needs_rollback());
        assert!(!state.needs_snapshot_restore());
    }

    #[test]
    fn ploam_prepare_alone_never_arms_local_datapath_teardown() {
        for mode in [
            AllocPreparation::HardwareManaged,
            AllocPreparation::SoftwarePloamSent,
            AllocPreparation::SoftwarePloamAcknowledged,
        ] {
            let mut state = BusinessTxState::new();
            let prep = state.prepare_once(|| Ok(mode)).unwrap();
            assert_eq!(prep, mode);
            assert!(
                !state.needs_rollback(),
                "prepare ({mode:?}) did not mutate local DBA/GEM and must not arm teardown"
            );
            assert!(!state.needs_snapshot_restore());
            // Repeat prepare is idempotent and does not re-invoke closure.
            assert_eq!(
                state
                    .prepare_once(|| panic!("prepare must be idempotent"))
                    .unwrap(),
                mode
            );
        }
    }

    #[test]
    fn failed_retry_with_existing_business_never_tears_down_working_datapath() {
        let mut retry = BusinessTxState::with_existing_business(true);
        retry
            .prepare_once(|| Ok(AllocPreparation::SoftwarePloamSent))
            .unwrap();
        assert!(!retry.needs_rollback());
        assert!(!retry.needs_snapshot_restore());

        // Even a mid-commit error must not trigger destructive teardown of the
        // previously working datapath, while snapshot-restoring backends still
        // restore their pre-tx register snapshot.
        assert!(retry
            .commit_once(|| Err(io::Error::other("injected transient DBA error")))
            .is_err());
        assert!(!retry.needs_rollback());
        assert!(retry.needs_snapshot_restore());
    }

    #[test]
    fn partial_commit_failure_on_fresh_slot_stays_armed_and_committed_tx_does_not() {
        let mut failed = BusinessTxState::new();
        failed
            .prepare_once(|| Ok(AllocPreparation::SoftwarePloamSent))
            .unwrap();
        assert!(!failed.needs_rollback());
        assert!(failed
            .commit_once(|| Err(io::Error::other("injected DBA write failure")))
            .is_err());
        assert_eq!(failed.phase(), BusinessTxPhase::Committing);
        assert!(failed.needs_rollback());
        assert!(failed.needs_snapshot_restore());
        failed.mark_rolled_back();
        assert!(!failed.needs_rollback());
        assert!(!failed.needs_snapshot_restore());

        // Successful commit is idempotent and disarms rollback.
        let mut ok = BusinessTxState::new();
        ok.prepare_once(|| Ok(AllocPreparation::SoftwarePloamSent))
            .unwrap();
        ok.commit_once(|| Ok(())).unwrap();
        assert_eq!(ok.phase(), BusinessTxPhase::Committed);
        assert!(!ok.needs_rollback());
        assert!(!ok.needs_snapshot_restore());
        ok.commit_once(|| panic!("commit must be idempotent"))
            .unwrap();
    }

    #[test]
    fn committed_business_epochs_isolate_retries_from_new_registrations() {
        let registry = CommittedBusinessEpochs::new();
        assert!(!registry.is_committed(3, 10));
        registry.mark_committed(3, 10);
        assert!(registry.is_committed(3, 10));
        // A new registration epoch on the same slot starts uncommitted.
        assert!(!registry.is_committed(3, 11));
        // Stale epoch clear cannot wipe a newer committed epoch.
        registry.mark_committed(3, 11);
        registry.clear(3, Some(10));
        assert!(registry.is_committed(3, 11));
        // Matching epoch clear removes it.
        registry.clear(3, Some(11));
        assert!(!registry.is_committed(3, 11));
    }
}
