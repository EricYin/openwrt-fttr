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
//!    Hardware failures restore the same registration's previous state, either
//!    inside the hardware commit lock or on drop for backends with early writes.

use std::io;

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
    Committing(AllocPreparation),
    /// Business datapath committed and persisted; `Drop` performs no rollback.
    Committed(AllocPreparation),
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
            BusinessTxPhase::AllocPrepared(prep)
            | BusinessTxPhase::Committing(prep)
            | BusinessTxPhase::Committed(prep) => Ok(prep),
            BusinessTxPhase::RolledBack => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "business transaction already rolled back",
            )),
            BusinessTxPhase::Idle => {
                let prep = prepare()?;
                self.phase = BusinessTxPhase::AllocPrepared(prep);
                Ok(prep)
            }
        }
    }

    /// A successful commit is idempotent. A failed commit may be retried by the
    /// backend after restoring hardware. Mark the attempt before running `commit`
    /// so backends with a transaction-wide snapshot can restore it on `Drop`.
    pub fn commit_once(&mut self, commit: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        match self.phase {
            BusinessTxPhase::Committed(_) => Ok(()),
            BusinessTxPhase::Idle => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "business Alloc-ID must be prepared before commit",
            )),
            BusinessTxPhase::RolledBack => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot commit a rolled-back business transaction",
            )),
            BusinessTxPhase::AllocPrepared(prep) | BusinessTxPhase::Committing(prep) => {
                self.datapath_mutated = true;
                self.phase = BusinessTxPhase::Committing(prep);
                commit()?;
                self.phase = BusinessTxPhase::Committed(prep);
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
                BusinessTxPhase::Committed(_) | BusinessTxPhase::RolledBack
            )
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
        assert!(!state.needs_snapshot_restore());
        let mut state = state;
        assert!(state
            .commit_once(|| panic!("prepare must precede commit"))
            .is_err());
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
                !state.needs_snapshot_restore(),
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
    fn failed_commit_can_retry_without_repreparing_and_keeps_hardware_mode() {
        let mut failed = BusinessTxState::new();
        failed
            .prepare_once(|| Ok(AllocPreparation::HardwareManaged))
            .unwrap();
        assert!(failed
            .commit_once(|| Err(io::Error::other("injected DBA write failure")))
            .is_err());
        assert_eq!(
            failed.phase(),
            BusinessTxPhase::Committing(AllocPreparation::HardwareManaged)
        );
        assert!(failed.needs_snapshot_restore());
        assert_eq!(
            failed
                .prepare_once(|| panic!("no second PLOAM during retry"))
                .unwrap(),
            AllocPreparation::HardwareManaged
        );
        failed.commit_once(|| Ok(())).unwrap();
        assert!(!failed.needs_snapshot_restore());
        failed
            .commit_once(|| panic!("commit must be idempotent"))
            .unwrap();
        assert_eq!(
            failed.prepare_once(|| panic!("already committed")).unwrap(),
            AllocPreparation::HardwareManaged
        );
    }
}
